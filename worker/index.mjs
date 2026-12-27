import { connect } from "cloudflare:sockets";
import ingress from "./ingress.mjs";

export default {
  connect(socket, env) {
    return ingress.connect(socket, env, connect);
  },
};
