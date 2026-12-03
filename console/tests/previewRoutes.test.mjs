import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createStaticHandler, createStaticRouter, StaticRouterProvider } from "react-router-dom";
import { createServer } from "vite";

let server;
let handler;
before(async () => {
  server = await createServer({ server: { middlewareMode: true, hmr: false } });
  const { previewRoute } = await server.ssrLoadModule("/src/app/preview/routes.tsx");
  handler = createStaticHandler([previewRoute]);
});
after(async () => { await server?.close(); });

async function render(path) {
  const context = await handler.query(new Request(`http://localhost/preview/${path}`));
  assert.equal(context.statusCode, 200);
  const router = createStaticRouter(handler.dataRoutes, context);
  return renderToStaticMarkup(createElement(StaticRouterProvider, { router, context, hydrate: false }));
}

test("sample asset links resolve to the requested asset, not the featured detail", async () => {
  const list = await render("assets");
  assert.match(list, /href="\/preview\/assets\/ASSET-1031"/);
  const detail = await render("assets/ASSET-1031");
  assert.match(detail, /<h1>payments-api<\/h1>/);
  assert.match(detail, /Development preview/);
  assert.match(await render("assets/unknown"), /Sample record not found/);
});

test("filtered sample findings link to their own sample records", async () => {
  const html = await render("findings?severity=critical");
  assert.match(html, /href="\/preview\/findings\/FIND-1042"/);
  assert.doesNotMatch(html, /href="\/preview\/findings\/FIND-1017"/);
});
