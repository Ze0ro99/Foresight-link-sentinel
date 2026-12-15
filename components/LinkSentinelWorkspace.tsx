"use client";
import { useState } from "react";
import { analyzePackageManifest, analyzePublicUrl } from "@/lib/domain.mjs";
type Analysis=ReturnType<typeof analyzePublicUrl>;
type ManifestAnalysis=ReturnType<typeof analyzePackageManifest>;
const LABELS:Record<string,string>={
 insecure_http:"Uses HTTP rather than HTTPS",ip_literal:"Uses a direct IP address",
 internationalized_hostname:"Hostname uses IDN/punycode encoding",many_subdomain_labels:"Contains an unusually long subdomain chain",
 non_standard_port:"Uses a non-standard port",url_shortener:"Uses a known URL-shortener domain",
 redirect_parameters:"Contains redirect or forwarding parameters",tracking_parameters:"Contains common tracking parameters",
 sensitive_query_parameters:"Contains parameter names associated with tokens or credentials",
 encoded_path_delimiters:"Path contains encoded delimiters that need careful interpretation",
 invalid_url:"The input is not a valid absolute URL",unsupported_scheme:"Only HTTP and HTTPS URLs can be inspected",
 embedded_credentials:"Embedded username or password is not accepted",local_hostname:"Local or internal hostnames are not accepted",
 private_or_reserved_ipv4:"Private or reserved IPv4 addresses are not accepted",
 private_or_reserved_ipv6:"Private or reserved IPv6 addresses are not accepted"
};
export default function LinkSentinelWorkspace(){
 const [input,setInput]=useState("");const [result,setResult]=useState<Analysis|null>(null);const [error,setError]=useState("");
 const [manifestInput,setManifestInput]=useState("");const [manifestResult,setManifestResult]=useState<ManifestAnalysis|null>(null);const [manifestError,setManifestError]=useState("");
 function submit(event:React.FormEvent<HTMLFormElement>){event.preventDefault();setError("");if(!input.trim()){setResult(null);setError("Enter a URL to inspect.");return;}setResult(analyzePublicUrl(input.trim()));}
 function submitManifest(event:React.FormEvent<HTMLFormElement>){event.preventDefault();setManifestError("");if(!manifestInput.trim()){setManifestResult(null);setManifestError("Paste a package.json document to inspect.");return;}setManifestResult(analyzePackageManifest(manifestInput));}
 const rejected=result?.status==="rejected";
 return <main className="page">
  <div className="top">FORESIGHT PATHS · LINK SENTINEL</div>
  <section className="card">
   <p>PASSIVE APPLICATION-LINK INSPECTOR</p><h1>Foresight Link Sentinel</h1>
   <p>Inspect URL structure, destination syntax and common redirect/tracking signals locally in this browser. The entered URL is not fetched, resolved through DNS or submitted to a third-party scanner.</p>
   <div className="sentinel-notice"><strong>Structural analysis only — not a malware verdict</strong><span>Private/local targets and embedded credentials are rejected. No website content, reputation feed or certificate is checked.</span></div>
   <form className="sentinel-form" onSubmit={submit}>
    <label>URL to inspect<input type="url" value={input} onChange={e=>setInput(e.target.value)} placeholder="https://example.com/path?source=..." autoComplete="off" spellCheck={false}/></label>
    <button type="submit">Inspect URL locally</button>
   </form>
   {error&&<div className="sentinel-error" role="alert">{error}</div>}
   {result&&<section className="sentinel-results">
    <div className="sentinel-results-head"><div><small>INSPECTION RESULT</small><h2>{rejected?"Input rejected":result.status.replaceAll("_"," ")}</h2></div><span className={"sentinel-status "+result.status}>{result.status.replaceAll("_"," ")}</span></div>
    {rejected?<div className="sentinel-error">{LABELS[result.reason??"invalid_url"]??result.reason}</div>:<>
     <div className="sentinel-metrics">
      <div><small>Hostname</small><strong>{result.host}</strong></div><div><small>Scheme</small><strong>{result.scheme?.toUpperCase()}</strong></div>
      <div><small>Port</small><strong>{result.port}</strong></div><div><small>Query keys</small><strong>{result.queryKeys?.length??0}</strong></div>
     </div>
     <div className="sentinel-url"><small>Normalized display URL (query values redacted)</small><code>{result.displayUrl}</code></div>
     {result.warnings.length?<div className="sentinel-warnings"><h3>Signals to review</h3>{result.warnings.map(w=><div className="sentinel-warning" key={w.code}><span className={"sentinel-dot "+w.level}/><div><strong>{LABELS[w.code]??w.code}</strong><small>{w.level.toUpperCase()}</small></div></div>)}</div>:<p>No structural flags were raised. This does not establish that the site is benign or safe.</p>}
     <p className="sentinel-foot">Fetch performed: no · DNS lookup: no · Verdict: not provided. Sensitive query values are masked in the displayed result.</p>
    </>}
   </section>}
  </section>
 </main>;
}
