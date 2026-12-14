import { DurableObject } from "cloudflare:workers";
import type { Env } from "./env";

export class Share extends DurableObject<Env> {}
