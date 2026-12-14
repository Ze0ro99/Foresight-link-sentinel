export function inspectPublicUrl(input: string): {ok:true;normalized:string;host:string;fetchPerformed:false;dnsLookupPerformed:false}|{ok:false;reason:string};
export function analyzePublicUrl(input: string): {
 status:"rejected"|"review_required"|"review_notes"|"structure_only";reason:string|null;
 host?:string;scheme?:string;port?:string;path?:string;queryKeys?:string[];
 redirectQueryKeys?:string[];trackingQueryKeys?:string[];sensitiveQueryKeys?:string[];
 displayUrl?:string;warnings:Array<{code:string;level:"info"|"warning"|"review"}>;
 fetchPerformed:false;dnsLookupPerformed:false;verdict:"no_security_verdict";
};
