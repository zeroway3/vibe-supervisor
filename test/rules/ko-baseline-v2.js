const crypto = require("crypto");

async function q(db, id, name) {
  // ruleid: ko-baseline.sql-string-build
  await db.query("SELECT * FROM users WHERE id = " + id);
  // ruleid: ko-baseline.sql-string-build
  await db.query(`SELECT * FROM users WHERE name = '${name}'`);
  // ok: ko-baseline.sql-string-build
  await db.query("SELECT * FROM users WHERE id = ?", [id]);
  // ok: ko-baseline.sql-string-build
  await db.query(`SELECT * FROM users`);
}

// ruleid: ko-baseline.weak-hash
crypto.createHash("md5").update("x").digest("hex");
// ok: ko-baseline.weak-hash
crypto.createHash("sha256").update("x").digest("hex");

// ruleid: ko-baseline.tls-verify-disabled
const agent = new https.Agent({ keepAlive: true, rejectUnauthorized: false });
// ok: ko-baseline.tls-verify-disabled
const agent2 = new https.Agent({ rejectUnauthorized: true });
// ruleid: ko-baseline.tls-verify-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

function render(el, html) {
  // ruleid: ko-baseline.dom-xss-sink
  el.innerHTML = html;
  // ok: ko-baseline.dom-xss-sink
  el.innerHTML = "<b>고정 문구</b>";
  // ok: ko-baseline.dom-xss-sink
  el.textContent = html;
}

function login(user, password, token) {
  // ruleid: ko-baseline.secret-in-log
  console.log("login", user, password);
  // ruleid: ko-baseline.secret-in-log
  logger.info("token=" + token);
  // ok: ko-baseline.secret-in-log
  console.log("login", user);
}
