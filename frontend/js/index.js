import { api } from "./api.js";

async function main() {
  try {
    const session = await api.get("/api/session");
    if (session && session.authenticated) {
      window.location.replace(session.is_admin ? "/admin" : "/console");
      return;
    }
  } catch (error) {
    /* fall through to login */
  }
  const next = new URLSearchParams(window.location.search).get("next");
  const target = next && next.startsWith("/") && !next.startsWith("//")
    ? "/login?next=" + encodeURIComponent(next)
    : "/login";
  window.location.replace(target);
}

main();
