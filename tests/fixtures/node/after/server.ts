import tls from "node:tls";
const a = tls.createServer({ key, cert, ecdhCurve: "X25519MLKEM768/P-256:P-384" });
const b = tls.createServer({ key, cert, ecdhCurve: 'auto' });
