export type PortalNetwork = "mainnet"|"testnet"|"unconfigured";
export function resolvePortalNetwork(env?:Record<string,string|undefined>):PortalNetwork;
export const PORTAL: Readonly<{id:string; title:string}>;
export function getPiApiBase(network:"mainnet"|"testnet", env?:Record<string,string|undefined>):string|null;
