// Legacy v0.2 intelligence page: kept for existing connection links; all intelligence now lives
// in the Internet Atlas, so this renders Atlas for the address.
import Atlas from "./atlas/Atlas";

export default function Intel({ address, port }: { address: string; port: number | null; appName: (id: string) => string }) {
  return <Atlas target={{ kind: "ip", value: address }} port={port} />;
}
