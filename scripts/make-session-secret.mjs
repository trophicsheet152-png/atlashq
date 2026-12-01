import { randomBytes } from "node:crypto";
console.log("SESSION_SECRET=" + randomBytes(48).toString("base64url"));
console.log("Copy this value into Cloudflare as the SESSION_SECRET secret.");
