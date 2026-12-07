// Cloudflare Worker that fronts get.samsec.com.ng. It serves the install
// scripts, streams release binaries, and serves the APT repository, Homebrew
// formula and Scoop manifest, all out of the R2 bucket bound as DIST. Every
// object is addressed by its path, so nothing about the backing store leaks.
export default {
  async fetch(req, env) {
    const p = new URL(req.url).pathname;

    if (p === "/" || p === "/install.sh") {
      return serve(env, "install.sh", "text/plain; charset=utf-8", { cache: false });
    }
    if (p === "/install.ps1") {
      return serve(env, "install.ps1", "text/plain; charset=utf-8", { cache: false });
    }
    // Binaries live at the bucket root but are published under /bin for a tidy URL.
    if (p.startsWith("/bin/")) {
      return serve(env, p.slice(5), "application/octet-stream", { attach: true });
    }
    if (p.length > 1) {
      const key = p.slice(1);
      return serve(env, key, contentType(key), { cache: cacheable(key) });
    }
    return new Response("not found\n", { status: 404 });
  },
};

async function serve(env, key, type, opts = {}) {
  const obj = await env.DIST.get(key);
  if (!obj) return new Response("not found\n", { status: 404 });
  const headers = { "content-type": type };
  // APT metadata must never be cached stale, or clients miss new releases.
  headers["cache-control"] = opts.cache === false ? "no-cache" : "public, max-age=300";
  if (opts.attach) headers["content-disposition"] = `attachment; filename="${key.split("/").pop()}"`;
  return new Response(obj.body, { headers });
}

// Release and Packages indexes change every publish, so they are served
// uncached; immutable pool artifacts and manifests may be cached briefly.
function cacheable(key) {
  return !(key.includes("/dists/") || key.endsWith("InRelease"));
}

function contentType(key) {
  if (key.endsWith(".deb")) return "application/vnd.debian.binary-package";
  if (key.endsWith(".gz")) return "application/gzip";
  if (key.endsWith(".json")) return "application/json";
  if (key.endsWith(".rb") || key.endsWith(".asc")) return "text/plain; charset=utf-8";
  if (key.endsWith(".exe")) return "application/octet-stream";
  // Packages, Release, InRelease and other index files are plain text.
  return "text/plain; charset=utf-8";
}
