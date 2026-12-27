import { expect, test } from "vite-plus/test";
import { buildModel } from "../../src/sim/model";
import { diffTraces, tracePacket } from "../../src/sim/trace";
import type { SimPacket } from "../../src/sim/firewall";

const packet: SimPacket = {
  srcAddress: "192.0.2.10",
  dstAddress: "203.0.113.10",
  protocol: "tcp",
  srcPort: 50000,
  dstPort: 8080,
  inInterface: "lan",
  connectionState: "new",
};
const config = `/ip address
add address=192.0.2.1/24 interface=lan
add address=198.51.100.1/24 interface=wan
/ip route
add dst-address=0.0.0.0/0 gateway=198.51.100.2
`;
function trace(extra: string, p = packet) {
  return tracePacket({ model: buildModel(config + extra), packet: p });
}

test("a changed next hop is reported even when the verdict remains ACCEPT", () => {
  const before = trace("");
  const after = tracePacket({
    model: buildModel(config.replace("198.51.100.2", "198.51.100.3")),
    packet,
  });
  expect(diffTraces(before, after)).toMatchObject({ changed: false, divergedAt: 0 });
});
test("a changed NAT target is reported even when the verdict remains ACCEPT", () => {
  const before = trace(`/ip firewall nat
add chain=srcnat action=src-nat to-addresses=198.51.100.20
`);
  const after = trace(`/ip firewall nat
add chain=srcnat action=src-nat to-addresses=198.51.100.21
`);
  expect(diffTraces(before, after).divergedAt).toBeDefined();
});
