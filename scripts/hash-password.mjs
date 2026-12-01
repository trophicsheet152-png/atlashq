import { createHash, pbkdf2Sync, randomBytes } from "node:crypto";
import process from "node:process";

const stdin = process.stdin;
const stdout = process.stdout;

if (!stdin.isTTY || typeof stdin.setRawMode !== "function") {
  console.error("Run this script in a real terminal so the password can be hidden.");
  process.exit(1);
}

let password = "";
stdout.write("Create owner password (16+ characters): ");
stdin.setRawMode(true);
stdin.setEncoding("utf8");
stdin.resume();

function finish() {
  stdin.setRawMode(false);
  stdin.pause();
  stdout.write("\n");
}

stdin.on("data", (chunk) => {
  for (const character of chunk) {
    if (character === "\u0003") {
      finish();
      password = "";
      process.exit(130);
    }
    if (character === "\r" || character === "\n") {
      finish();
      if (password.length < 16 || password.length > 128) {
        password = "";
        console.error("Use a password between 16 and 128 characters.");
        process.exit(1);
      }
      const salt = randomBytes(16);
      const iterations = 310000;
      const derived = pbkdf2Sync(password, salt, iterations, 32, "sha256");
      password = "";
      const format = (buffer) => buffer.toString("base64");
      console.log("ADMIN_PASSWORD_HASH=PBKDF2$" + iterations + "$" + format(salt) + "$" + format(derived));
      console.log("Copy the hash into Cloudflare as the ADMIN_PASSWORD_HASH secret.");
      process.exit(0);
    }
    if (character === "\u007f" || character === "\b") {
      password = password.slice(0, -1);
    } else if (character >= " " && character !== "\u007f") {
      password += character;
    }
  }
});