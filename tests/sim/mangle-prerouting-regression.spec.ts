import { expect, test } from "vite-plus/test";
import { buildModel } from "../../src/sim/model";
import { tracePacket } from "../../src/sim/trace";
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

test("mangle matches the original destination before DNAT", () => {
  const result = trace(`/ip route
add dst-address=0.0.0.0/0 gateway=198.51.100.3 routing-table=alternate
/ip firewall mangle
add chain=prerouting action=mark-routing dst-address=203.0.113.10 new-routing-mark=alternate
/ip firewall nat
add chain=dstnat action=dst-nat dst-address=203.0.113.10 to-addresses=203.0.113.20
`);
  expect(result.routing?.gateway).toBe("198.51.100.3");
});
test("matching accept terminates mangle prerouting before later marks", () => {
  const result = trace(`/ip route
add dst-address=0.0.0.0/0 gateway=198.51.100.3 routing-table=alternate
/ip firewall mangle
add chain=prerouting action=accept src-address=192.0.2.10
add chain=prerouting action=mark-routing new-routing-mark=alternate
`);
  expect(result.routing?.gateway).toBe("198.51.100.2");
});
