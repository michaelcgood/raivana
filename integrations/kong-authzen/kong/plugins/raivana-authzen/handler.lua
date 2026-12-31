-- raivana-authzen: authorize MCP tool calls and API requests at Kong with an OpenID AuthZEN 1.0 PDP
-- (`raivana serve-authzen`). Runs in the access phase and fails closed by default.
local cjson = require "cjson.safe"
local http = require "resty.http"

local kong = kong
local ngx = ngx
local type, tostring, pairs, ipairs = type, tostring, pairs, ipairs
local fmt, lower, find, gsub = string.format, string.lower, string.find, string.gsub
local concat = table.concat

local EVALUATION_PATH = "/access/v1/evaluation"
-- JSON-RPC error codes for MCP clients: -32600 invalid request, -32603 internal error; -32001 and -32003 are
-- implementation-defined server errors for "unauthenticated" and "forbidden by policy".
local JSONRPC_CODES = { [400] = -32600, [401] = -32001, [403] = -32003, [413] = -32600 }

local RaivanaAuthzen = {
  PRIORITY = 940, -- after authentication (>= 1000) and acl (950)
  VERSION = "0.1.1",
}

-- --------------------------------------------------------------------------- helpers
local function b64url_decode(s)
  s = gsub(gsub(s, "-", "+"), "_", "/")
  local pad = #s % 4
  if pad == 2 then
    s = s .. "=="
  elseif pad == 3 then
    s = s .. "="
  elseif pad == 1 then
    return nil
  end
  return ngx.decode_base64(s)
end

-- Claims of the bearer token. With `jwt_require_verified`, only a token that Kong's jwt plugin verified on this
-- request is used (it stores the raw token in kong.ctx.shared.authenticated_jwt_token).
local function jwt_claims(conf)
  local token = kong.ctx.shared.authenticated_jwt_token
  if not token and not conf.jwt_require_verified then
    local authz = kong.request.get_header("Authorization")
    if type(authz) == "string" then
      local _, _, t = find(authz, "^[Bb]earer%s+(.+)$")
      token = t
    end
  end
  if type(token) ~= "string" then
    return nil, "no verified JWT on this request"
  end
  local _, _, payload = find(token, "^[^.]+%.([^.]+)%.")
  local raw = payload and b64url_decode(payload)
  local claims = raw and cjson.decode(raw)
  if type(claims) ~= "table" then
    return nil, "malformed JWT payload"
  end
  return claims
end

local function subject_id(conf, claims)
  if conf.subject_source == "consumer" then
    local consumer = kong.client.get_consumer()
    if not consumer then
      return nil, "no authenticated consumer"
    end
    return consumer.username or consumer.custom_id or consumer.id
  elseif conf.subject_source == "header" then
    local v = kong.request.get_header(conf.subject_header)
    if type(v) ~= "string" or v == "" then
      return nil, "missing subject header " .. conf.subject_header
    end
    return v
  end
  if not claims then
    return nil, "no JWT claims"
  end
  local v = claims[conf.subject_claim]
  if type(v) ~= "string" and type(v) ~= "number" then
    return nil, "JWT has no " .. conf.subject_claim .. " claim"
  end
  return tostring(v)
end

local function server_id(conf)
  if conf.mcp_server and conf.mcp_server ~= "" then
    return conf.mcp_server
  end
  local service = kong.router.get_service()
  return service and (service.name or service.id) or nil
end

local function tool_id(conf, server, tool)
  local id = gsub(conf.tool_id_template, "{server}", function() return server or "" end)
  return (gsub(id, "{tool}", function() return tool end))
end

local function is_json(ct)
  return type(ct) == "string" and find(lower(ct), "json", 1, true) ~= nil
end

local function in_list(list, v)
  for _, x in ipairs(list or {}) do
    if x == v then
      return true
    end
  end
  return false
end

-- --------------------------------------------------------------------------- request parsing
-- Returns the JSON-RPC message when the request carries one, false when it is plain HTTP, or nil + status + error.
local function jsonrpc_message()
  if not is_json(kong.request.get_header("Content-Type")) then
    return false
  end
  local raw = kong.request.get_raw_body()
  if raw == nil then
    local len = tonumber(kong.request.get_header("Content-Length") or "0") or 0
    if len > 0 then -- the body was buffered to disk: it cannot be inspected, so it cannot be authorized
      return nil, 413, "request body too large to authorize"
    end
    return false
  end
  if raw == "" then
    return false
  end
  local body = cjson.decode(raw)
  if type(body) ~= "table" then
    return nil, 400, "invalid JSON body"
  end
  if body[1] ~= nil then
    return nil, 400, "JSON-RPC batches are not supported"
  end
  if body.jsonrpc == "2.0" and type(body.method) == "string" then
    return body
  end
  return false
end

-- --------------------------------------------------------------------------- session taint
local function session_key(conf, subject, server)
  if conf.session_scope == "subject" then
    return "s:" .. subject
  end
  local sid = kong.request.get_header(conf.session_header)
  if type(sid) ~= "string" or sid == "" then
    return nil
  end
  -- keyed by subject too, so one caller cannot read or reset another caller's session
  return "h:" .. subject .. "\0" .. sid
end

local function load_session(dict, key)
  if not (dict and key) then
    return { private_data = false, untrusted_input = false }
  end
  local s = cjson.decode(dict:get(key) or "")
  return {
    private_data = type(s) == "table" and s.private_data == true,
    untrusted_input = type(s) == "table" and s.untrusted_input == true,
  }
end

-- --------------------------------------------------------------------------- AuthZEN
local function build_request(conf, subject, msg, server, session, claims)
  local http_method = kong.request.get_method()
  local req = {
    subject = { type = conf.subject_type, id = subject },
    context = {},
  }
  if msg then
    local params = type(msg.params) == "table" and msg.params or {}
    req.action = { name = msg.method, properties = { http_method = http_method } }
    if msg.method == "tools/call" then
      local name = params.name
      if type(name) ~= "string" or name == "" then
        return nil, "tools/call without a tool name"
      end
      req.action.properties.tool = name
      req.resource = { type = "tool", id = tool_id(conf, server, name), properties = { server = server } }
      if conf.forward_arguments and type(params.arguments) == "table" then
        req.context.arguments = params.arguments
      end
    elseif msg.method == "resources/read" or msg.method == "resources/subscribe" then
      if type(params.uri) ~= "string" then
        return nil, msg.method .. " without a uri"
      end
      req.resource = { type = "resource", id = params.uri, properties = { server = server } }
    elseif msg.method == "prompts/get" then
      req.resource = { type = "prompt", id = tostring(params.name), properties = { server = server } }
    else
      req.resource = { type = "mcp_server", id = server or "unknown" }
    end
    req.context.session = session
  else
    local service, route = kong.router.get_service(), kong.router.get_route()
    req.action = { name = http_method }
    req.resource = { type = "route", id = kong.request.get_path(), properties = {
      service = service and service.name or nil, route = route and route.name or nil } }
  end
  if claims and conf.delegation_from_jwt then
    req.context.delegation = { aud = claims.aud, exp = claims.exp, act = claims.act }
  end
  return req
end

-- lua-resty-http's errors for a connection that the PDP closed, which it also does to a request it finds too large
local MAX_BODY = 1048576 -- what serve-authzen reads
local CUT_OFF = { "closed", "broken pipe", "reset by peer" }

-- Returns the decision, or nil + error + true if the PDP is not down but did not take this request: the caller chose
-- what is in it, so fail_open must not let it through.
local function evaluate(conf, req)
  local body, eerr = cjson.encode(req)
  if not body then
    return nil, "cannot encode request: " .. tostring(eerr), true
  end
  if #body > MAX_BODY then -- a proxy in front of the PDP can report its refusal as a 502
    return nil, "request too large for the PDP", true
  end
  local url = gsub(conf.authzen_url, "/+$", "") .. EVALUATION_PATH
  local httpc = http.new()
  httpc:set_timeout(conf.timeout_ms)
  local headers = { ["Content-Type"] = "application/json", ["Accept"] = "application/json" }
  local rid = kong.request.get_header("X-Request-ID")
  -- the client chooses it and the PDP repeats it: one that is long or unusual can make a proxy in between answer 502
  if type(rid) == "string" and #rid <= 200 and find(rid, "^[!-~]+$") then
    headers["X-Request-ID"] = rid
  end
  local res, err = httpc:request_uri(url, {
    method = "POST", body = body, headers = headers, ssl_verify = conf.ssl_verify,
    keepalive_timeout = 60000, keepalive_pool = 32,
  })
  if not res then
    err = tostring(err)
    for _, s in ipairs(CUT_OFF) do
      if err:find(s, 1, true) then
        return nil, "PDP closed the connection: " .. err, true
      end
    end
    return nil, "PDP unreachable: " .. err
  end
  if res.status ~= 200 then
    return nil, fmt("PDP returned HTTP %d", res.status), res.status >= 400 and res.status < 500
  end
  local decision = cjson.decode(res.body or "")
  if type(decision) ~= "table" or type(decision.decision) ~= "boolean" then
    return nil, "PDP returned an invalid AuthZEN response"
  end
  return decision
end

-- --------------------------------------------------------------------------- responses
local function decision_headers(conf, verdict, ctx)
  if not conf.forward_decision_headers then
    return nil
  end
  local p = conf.decision_header_prefix
  local h = { [p .. "Decision"] = verdict }
  if type(ctx) == "table" then
    if type(ctx.id) == "string" then
      h[p .. "Id"] = ctx.id
    end
    if type(ctx.reason) == "string" then
      h[p .. "Reason"] = ctx.reason
    end
    local rules = {}
    for _, r in ipairs(type(ctx.reasons) == "table" and ctx.reasons or {}) do
      if type(r) == "table" and type(r.rule_id) == "string" then
        rules[#rules + 1] = r.rule_id
      end
    end
    if #rules > 0 then
      h[p .. "Rules"] = concat(rules, ",")
    end
  end
  return h
end

local function reject(status, message, msg, extra, headers)
  if msg and msg.id ~= nil then
    local data = extra or {}
    return kong.response.exit(status, {
      jsonrpc = "2.0", id = msg.id, error = { code = JSONRPC_CODES[status] or -32603, message = message, data = data },
    }, headers)
  end
  local body = { message = message }
  for k, v in pairs(extra or {}) do
    body[k] = v
  end
  return kong.response.exit(status, body, headers)
end

-- --------------------------------------------------------------------------- access phase
function RaivanaAuthzen:access(conf)
  local msg, status, perr = jsonrpc_message()
  if msg == nil then
    return reject(status, perr)
  end
  local claims, cerr
  if conf.subject_source == "jwt_claim" or conf.delegation_from_jwt then
    claims, cerr = jwt_claims(conf)
    if not claims then
      return reject(401, "Unauthorized: " .. cerr, msg or nil)
    end
  end
  local subject, serr = subject_id(conf, claims)
  if not subject then
    return reject(401, "Unauthorized: " .. serr, msg or nil)
  end
  -- pass-through methods skip the decision, not the subject check above
  if msg and in_list(conf.passthrough_methods, msg.method) then
    return
  end

  local server = server_id(conf)
  local dict, key
  if msg then
    key = session_key(conf, subject, server)
    if not key and conf.require_session then
      return reject(400, "missing session header " .. conf.session_header, msg)
    end
    dict = ngx.shared[conf.session_dict]
    if key and not dict then
      kong.log.err("lua_shared_dict '", conf.session_dict, "' is not defined: session taint cannot be tracked")
      return reject(503, "Service Unavailable: authorization is misconfigured", msg)
    end
  end

  local req, rerr = build_request(conf, subject, msg or nil, server, load_session(dict, key), claims)
  if not req then
    return reject(400, "Bad Request: " .. rerr, msg or nil)
  end

  local res, err, rejected = evaluate(conf, req)
  if not res then
    if conf.fail_open and not rejected then
      kong.log.warn("authorization skipped (fail_open): ", err)
      local h = decision_headers(conf, "fail-open")
      for k, v in pairs(h or {}) do
        kong.service.request.set_header(k, v)
      end
      return
    end
    kong.log.err("authorization failed closed: ", err)
    return reject(503, "Service Unavailable: authorization decision unavailable", msg or nil)
  end

  local ctx = type(res.context) == "table" and res.context or {}
  if res.decision ~= true then
    local extra = { decision_id = ctx.id, reason = ctx.reason }
    if type(ctx.obligations) == "table" and ctx.obligations[1] ~= nil then
      extra.obligations = ctx.obligations
    end
    return reject(403, "Forbidden by policy", msg or nil, extra, decision_headers(conf, "deny", ctx))
  end

  -- permitted: record what this call adds to the session (only after a permit; never from the client)
  if dict and key and type(ctx.session_after) == "table" then
    local after = {
      private_data = ctx.session_after.private_data == true,
      untrusted_input = ctx.session_after.untrusted_input == true,
    }
    local ok, serr2 = dict:set(key, cjson.encode(after), conf.session_ttl)
    if not ok then
      kong.log.err("could not record session taint: ", serr2)
      return reject(503, "Service Unavailable: session state unavailable", msg)
    end
  end
  for k, v in pairs(decision_headers(conf, "permit", ctx) or {}) do
    kong.service.request.set_header(k, v)
  end
end

return RaivanaAuthzen
