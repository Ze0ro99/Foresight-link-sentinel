import LinkSentinelWorkspace from "@/components/LinkSentinelWorkspace";
import { resolvePortalNetwork } from "@/lib/portal-contract.mjs";

export default function Home(){
  const network = resolvePortalNetwork(process.env);
  return <LinkSentinelWorkspace network={network}/>;
}
