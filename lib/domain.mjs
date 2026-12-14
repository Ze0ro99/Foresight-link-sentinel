const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const REDIRECT_KEYS = new Set(["url","uri","next","redirect","redirect_uri","return","return_to","continue","target","dest","destination","callback","callback_url","forward"]);
const SENSITIVE_KEYS = new Set(["token","access_token","refresh_token","code","state","key","api_key","apikey","password","passwd","secret","session","auth","sig","signature"]);
const SHORTENERS = new Set(["bit.ly","t.co","tinyurl.com","is.gd","ow.ly","buff.ly","rebrand.ly","cutt.ly","shorturl.at","lnkd.in"]);

function privateOrReservedIpv4(host) {
  if (!IPV4.test(host)) return false;
  const [a,b,c,d] = host.split(".").map(Number);
  if ([a,b,c,d].some(n => n > 255)) return true;
  return a === 0 || a === 10 || a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224;
}

function privateOrReservedIpv6(host) {
  if (!(host.startsWith("[") && host.endsWith("]"))) return false;
  const ip = host.slice(1,-1).toLowerCase();
  return ip === "::" || ip === "::1" ||
    ip.startsWith("fc") || ip.startsWith("fd") ||
    /^fe[89ab]/.test(ip) ||
    ip.startsWith("ff") ||
    ip.startsWith("::ffff:") ||
    ip.startsWith("2001:db8") ||
    ip.startsWith("2001:10:") ||
    ip.startsWith("2001:20:") ||
    ip.startsWith("2002:") ||
    ip.startsWith("100:");
}

export function inspectPublicUrl(input) {
  let url;
  try { url = new URL(String(input)); } catch { return { ok: false, reason: "invalid_url" }; }
  if (!["https:", "http:"].includes(url.protocol)) return { ok: false, reason: "unsupported_scheme" };
  if (url.username || url.password) return { ok: false, reason: "embedded_credentials" };
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return { ok: false, reason: "local_hostname" };
  }
  if (privateOrReservedIpv4(host)) return { ok: false, reason: "private_or_reserved_ipv4" };
  if (privateOrReservedIpv6(host)) return { ok: false, reason: "private_or_reserved_ipv6" };
  url.hash = "";
  return { ok: true, normalized: url.toString(), host, fetchPerformed: false, dnsLookupPerformed: false };
}

export function analyzePublicUrl(input) {
  const inspected = inspectPublicUrl(input);
  if (!inspected.ok) {
    return { status: "rejected", reason: inspected.reason, warnings: [], fetchPerformed: false, dnsLookupPerformed: false, verdict: "no_security_verdict" };
  }
  const url = new URL(inspected.normalized);
  const host = inspected.host;
  const queryKeys = [...new Set([...url.searchParams.keys()].map(key => key.toLowerCase()))].sort();
  const sensitiveQueryKeys = queryKeys.filter(key =>
    SENSITIVE_KEYS.has(key) || /(?:^|_)(token|secret|password|passwd|api_key|signature|sig|session|auth)(?:$|_)/.test(key)
  );
  const redirectQueryKeys = queryKeys.filter(key => REDIRECT_KEYS.has(key));
  const trackingQueryKeys = queryKeys.filter(key =>
    key.startsWith("utm_") || ["gclid","fbclid","msclkid","mc_cid","mc_eid","ref_src"].includes(key)
  );
  const warnings = [];
  const warn = (code, level = "info") => warnings.push({ code, level });
  if (url.protocol === "http:") warn("insecure_http","warning");
  if (host.startsWith("[") || IPV4.test(host)) warn("ip_literal","review");
  if (host.includes("xn--")) warn("internationalized_hostname","review");
  if (host.split(".").length >= 5) warn("many_subdomain_labels","review");
  if (url.port && !["80","443"].includes(url.port)) warn("non_standard_port","warning");
  if (SHORTENERS.has(host)) warn("url_shortener","review");
  if (redirectQueryKeys.length) warn("redirect_parameters","review");
  if (trackingQueryKeys.length) warn("tracking_parameters","info");
  if (sensitiveQueryKeys.length) warn("sensitive_query_parameters","review");
  if (/%2e|%2f|%5c/i.test(url.pathname)) warn("encoded_path_delimiters","warning");

  const display = new URL(url.toString());
  for (const key of [...display.searchParams.keys()]) display.searchParams.set(key,"REDACTED");
  return {
    status: warnings.some(item => item.level === "review") ? "review_required" : warnings.length ? "review_notes" : "structure_only",
    reason: null, host, scheme: url.protocol.slice(0,-1),
    port: url.port || (url.protocol === "https:" ? "443" : "80"),
    path: url.pathname || "/",
    queryKeys: [...new Set([...display.searchParams.keys()])].sort(),
    redirectQueryKeys, trackingQueryKeys, sensitiveQueryKeys,
    displayUrl: display.toString(), warnings,
    fetchPerformed: false, dnsLookupPerformed: false, verdict: "no_security_verdict"
  };
}
