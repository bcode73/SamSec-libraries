// Cloudflare Worker that fronts get.samsec.com.ng. It serves the install
// scripts and streams the release binaries out of the R2 bucket bound as DIST,
// so nothing about the backing store is exposed to the client.
export default {
  async fetch(req, env) {
    const p = new URL(req.url).pathname;

    if (p === "/" || p === "/install.sh") {
      return serve(env, "install.sh", "text/plain; charset=utf-8");
    }
    if (p === "/install.ps1") {
      return serve(env, "install.ps1", "text/plain; charset=utf-8");
    }
    if (p.startsWith("/bin/")) {
      const key = p.slice(5);
      const obj = await env.DIST.get(key);
      if (!obj) return new Response("not found\n", { status: 404 });
      return new Response(obj.body, {
        headers: {
          "content-type": "application/octet-stream",
          "content-disposition": `attachment; filename="${key}"`,
        },
      });
    }
    return new Response("not found\n", { status: 404 });
  },
};

async function serve(env, key, contentType) {
  const obj = await env.DIST.get(key);
  if (!obj) return new Response(`${key} missing\n`, { status: 500 });
  return new Response(obj.body, {
    headers: { "content-type": contentType, "cache-control": "no-cache" },
  });
}
