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


const LIFECYCLE_SCRIPTS = new Set(["preinstall", "install", "postinstall"]);
const DIRECT_DEPENDENCY_SOURCE = /^(?:git(?:\+|:)|github:|https?:|file:)/i;
const FLOATING_DEPENDENCY_VERSION = /^(?:\*|latest)$/i;
const DOWNLOAD_OR_SHELL_COMMAND = /\b(?:curl|wget|iwr|invoke-webrequest|powershell|pwsh)\b|\beval\s*\(/i;

/**
 * Reviews a user-pasted package.json as inert text.
 * It never installs packages, executes scripts, resolves dependencies or makes network requests.
 */
export function analyzePackageManifest(input) {
  const source = String(input ?? "");
  const rejected = (reason) => ({
    status: "rejected",
    reason,
    dependencyCount: 0,
    findings: [],
    fetchPerformed: false,
    scriptsExecuted: false,
    verdict: "static_manifest_review_only"
  });

  if (!source.trim()) return rejected("empty_manifest");
  if (source.length > 262144) return rejected("manifest_too_large");

  let manifest;
  try {
    manifest = JSON.parse(source);
  } catch {
    return rejected("invalid_json");
  }
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return rejected("manifest_must_be_object");
  }

  const findings = [];
  const add = (code, level, title, recommendation) => {
    findings.push({ code, level, title, recommendation });
  };

  const dependencySections = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
  const dependencies = dependencySections.flatMap(section => {
    const value = manifest[section];
    if (!value || typeof value !== "object" || Array.isArray(value)) return [];
    return Object.entries(value).map(([name, spec]) => ({ name, spec: String(spec), section }));
  });

  if (typeof manifest.name !== "string" || !manifest.name.trim()) {
    add("missing_package_name", "info", "Package name is missing", "Add a stable package name to improve traceability.");
  }
  if (typeof manifest.version !== "string" || !manifest.version.trim()) {
    add("missing_package_version", "info", "Package version is missing", "Use an explicit version for release and provenance tracking.");
  }

  const scripts = manifest.scripts && typeof manifest.scripts === "object" && !Array.isArray(manifest.scripts)
    ? manifest.scripts
    : {};
  for (const name of LIFECYCLE_SCRIPTS) {
    if (typeof scripts[name] === "string" && scripts[name].trim()) {
      add("install_lifecycle_script", "review", "Install lifecycle script requires manual review", "Review the script and every transitive dependency before installing; prefer removing unnecessary install-time execution.");
    }
  }
  for (const [name, command] of Object.entries(scripts)) {
    if (typeof command === "string" && DOWNLOAD_OR_SHELL_COMMAND.test(command)) {
      add("download_or_dynamic_execution_script", "warning", "Script contains download or dynamic-execution commands", "Inspect the exact command and pin verified artifacts; do not run it until its source and integrity are established.");
    }
  }

  for (const dependency of dependencies) {
    if (FLOATING_DEPENDENCY_VERSION.test(dependency.spec.trim())) {
      add("floating_dependency_version", "review", "Dependency uses a floating version", "Pin an exact reviewed version and commit the lockfile for reproducible builds.");
    } else if (DIRECT_DEPENDENCY_SOURCE.test(dependency.spec.trim())) {
      add("non_registry_dependency_source", "review", "Dependency points outside a versioned package registry", "Verify the repository or URL, immutable commit, license and integrity before use.");
    }
  }

  if (!manifest.engines || typeof manifest.engines.node !== "string") {
    add("node_engine_not_declared", "info", "Supported Node.js version is not declared", "Declare and test the supported Node.js range in engines.node.");
  }
  if (!Object.keys(scripts).some(name => ["test", "test:ci"].includes(name))) {
    add("test_script_not_declared", "info", "No package test script is declared", "Add an automated test command and make it required in CI.");
  }

  const reviewCount = findings.filter(item => item.level === "review" || item.level === "warning").length;
  return {
    status: reviewCount ? "review_required" : findings.length ? "review_notes" : "structure_only",
    reason: null,
    packageName: typeof manifest.name === "string" ? manifest.name.slice(0, 120) : null,
    version: typeof manifest.version === "string" ? manifest.version.slice(0, 80) : null,
    dependencyCount: dependencies.length,
    findings,
    fetchPerformed: false,
    scriptsExecuted: false,
    verdict: "static_manifest_review_only"
  };
}
