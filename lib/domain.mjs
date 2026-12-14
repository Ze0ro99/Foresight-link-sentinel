const IPV4 = /^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$/;

export function inspectPublicUrl(input) {
  let url;
  try { url = new URL(String(input)); } catch { return { ok: false, reason: "invalid_url" }; }
  if (!["https:", "http:"].includes(url.protocol)) return { ok: false, reason: "unsupported_scheme" };
  if (url.username || url.password) return { ok: false, reason: "embedded_credentials" };
  const host = url.hostname.toLowerCase().replace(/\\.$/, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return { ok: false, reason: "local_hostname" };
  }
  if (IPV4.test(host)) {
    const octets = host.split(".").map(Number);
    if (octets.some(n => n > 255) || octets[0] === 10 || octets[0] === 127 ||
        (octets[0] === 169 && octets[1] === 254) ||
        (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
        (octets[0] === 192 && octets[1] === 168) || octets[0] === 0) {
      return { ok: false, reason: "private_or_reserved_ipv4" };
    }
  }
  if (host === "::1" || host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80:")) {
    return { ok: false, reason: "private_or_reserved_ipv6" };
  }
  url.hash = "";
  return { ok: true, normalized: url.toString(), host, fetchPerformed: false };
}
