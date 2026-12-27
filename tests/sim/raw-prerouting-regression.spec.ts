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

test("a matching RAW prerouting drop blocks an otherwise accepted packet", () => {
  const result = trace(`/ip firewall raw
add chain=prerouting action=drop src-address=192.0.2.10
`);
  expect(result.verdict).toBe("drop");
  expect(result.steps[0]?.chain).toBe("raw:prerouting");
  expect(result.routing).toBeUndefined();
});
test("disabled and nonmatching RAW rules do not block traffic", () => {
  expect(
    trace(`/ip firewall raw
add chain=prerouting action=drop disabled=yes
add chain=prerouting action=drop src-address=192.0.2.11
`).verdict,
  ).toBe("accept");
});
test("unsupported RAW actions cannot silently accept traffic", () => {
  expect(
    trace(`/ip firewall raw
add chain=prerouting action=notrack
`).verdict,
  ).toBe("unknown");
});
