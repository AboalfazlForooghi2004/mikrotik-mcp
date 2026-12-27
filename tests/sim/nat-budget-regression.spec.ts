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

test("exhausted NAT traversal cannot become a confident ACCEPT", () => {
  const rules = Array.from(
    { length: 500 },
    () => "add chain=dstnat action=accept src-address=10.0.0.1",
  ).join("\n");
  const result = trace(`/ip firewall nat
${rules}
add chain=dstnat action=dst-nat to-addresses=192.0.2.99
`);
  expect(result.verdict).toBe("unknown");
  expect(result.unmodelled).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ section: "/ip/firewall/nat", what: "traversal limit" }),
    ]),
  );
  expect(result.nat).toHaveLength(0);
});
test("an uncertain NAT rule is not applied speculatively", () => {
  const result = trace(`/ip firewall nat
add chain=dstnat action=dst-nat layer7-protocol=foo to-addresses=192.0.2.99
`);
  expect(result.verdict).toBe("unknown");
  expect(result.nat).toHaveLength(0);
});
