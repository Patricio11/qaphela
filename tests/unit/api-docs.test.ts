import { describe, expect, it } from "vitest";
import { baseOf, getOperations, inlineSpecification, isSpecification, looksLikeDocsPage, MOST_SCRIPTS_OF_A_PAGE, readDocs } from "@/lib/engine/api-docs";
import { schemathesisCommand, SPEC_FILE } from "@/lib/runners/schemathesis";

const SPEC = { openapi: "3.0.0", info: { title: "Orders", version: "2" }, servers: [{ url: "/b2b/v2" }], paths: { "/orders": { post: {} }, "/orders/{id}": { get: {} } } };
const PAGE = "http://shop.test/api-docs/";

describe("a page that may show an API is known by its path", () => {
  it("the usual names, with and without a slash or an index page", () => {
    for (const path of ["/api-docs", "/api-docs/", "/swagger", "/swagger/index.html", "/swagger-ui.html", "/swagger-ui/", "/docs", "/v2/docs/", "/redoc", "/api/documentation", "/apidocs", "/api_docs"]) {
      expect(looksLikeDocsPage(`http://shop.test${path}`), path).toBe(true);
    }
  });

  it("and nothing else", () => {
    for (const path of ["/", "/products", "/docs/guide/install", "/api/orders", "/swagger.json", "/documents/7", "/api-docs/swagger-ui-init.js"]) expect(looksLikeDocsPage(`http://shop.test${path}`), path).toBe(false);
    expect(looksLikeDocsPage("not an address")).toBe(false);
  });
});

describe("a specification that a page carries", () => {
  it("is read out of the script that swagger-ui-express writes", () => {
    // As Juice Shop's /api-docs/swagger-ui-init.js has it.
    const script = `window.onload = function() {\n  var url = window.location.search.match(/url=([^&]+)/);\n  var options = {\n  "swaggerDoc": ${JSON.stringify(SPEC, null, 2)},\n  "customOptions": {}\n};\n  url = options.swaggerUrl || url\n  var ui = SwaggerUIBundle({ spec: options.swaggerDoc, dom_id: '#swagger-ui' })\n}`;
    expect(inlineSpecification(script)).toEqual(SPEC);
    expect(readDocs(script, PAGE, "script").inline).toEqual(SPEC);
  });

  it("is read where the page hands it to the viewer as `spec`, and where the whole text is one", () => {
    expect(inlineSpecification(`<script>SwaggerUIBundle({ dom_id: "#ui", spec: ${JSON.stringify(SPEC)} })</script>`)).toEqual(SPEC);
    expect(inlineSpecification(`  ${JSON.stringify(SPEC)}`)).toEqual(SPEC);
    expect(inlineSpecification(JSON.stringify({ swagger: "2.0", basePath: "/v1", paths: {} }))).toMatchObject({ swagger: "2.0" });
  });

  it("a brace inside a text of the document does not end it", () => {
    const tricky = { ...SPEC, info: { title: 'Orders } and "more" {', version: "2" } };
    expect(inlineSpecification(`var options = {"swaggerDoc": ${JSON.stringify(tricky)}, "x": {}}`)).toEqual(tricky);
  });

  it("nothing is taken that is not JSON, or is not a specification", () => {
    // Written as a JavaScript object: not read.
    expect(inlineSpecification('SwaggerUIBundle({ spec: { openapi: "3.0.0", paths: {} } })')).toBeNull();
    expect(inlineSpecification('var options = { "swaggerDoc": {"hello": "world"} }')).toBeNull();
    expect(inlineSpecification('var options = { "swaggerDoc": {"openapi": "3.0.0"} }')).toBeNull();
    expect(inlineSpecification('var options = { "swaggerDoc": {"openapi": "3.0.0", "paths": {}')).toBeNull();
    expect(inlineSpecification("<h1>Docs</h1>")).toBeNull();
    expect(inlineSpecification("")).toBeNull();
    expect(isSpecification({ openapi: "4.0.0", paths: {} })).toBe(false);
    expect(isSpecification({ openapi: 3, paths: {} })).toBe(false);
    expect(isSpecification([SPEC])).toBe(false);
  });
});

describe("a specification that a page names", () => {
  it("Swagger UI: one address, or a list of them, made whole against the page", () => {
    expect(readDocs('<script>SwaggerUIBundle({ url: "../spec/v1/definition", dom_id: "#ui" })</script>', PAGE).links).toEqual(["http://shop.test/spec/v1/definition"]);
    expect(readDocs("window.ui = SwaggerUIBundle({\n  urls: [{ url: '/v1.json', name: 'v1' }, {url:\"https://api.shop.test/v2.yaml\",name:\"v2\"}],\n})", PAGE, "script").links).toEqual(["http://shop.test/v1.json", "https://api.shop.test/v2.yaml"]);
    // The settings springdoc serves, as JSON.
    expect(readDocs('{"configUrl":"/v3/api-docs/swagger-config","urls":[{"url":"/v3/api-docs/public","name":"public"}]}', PAGE, "script").links.sort()).toEqual(["http://shop.test/v3/api-docs/public", "http://shop.test/v3/api-docs/swagger-config"]);
  });

  it("Redoc and the others", () => {
    expect(readDocs('<redoc spec-url="/internal/definition.yaml"></redoc>', PAGE).links).toEqual(["http://shop.test/internal/definition.yaml"]);
    expect(readDocs("Redoc.init('/defs/main', {}, document.getElementById('r'))", PAGE).links).toEqual(["http://shop.test/defs/main"]);
    expect(readDocs('<elements-api apiDescriptionUrl="/defs/a.json" router="hash" />', PAGE).links).toEqual(["http://shop.test/defs/a.json"]);
  });

  it("not a picture, a style, a script, or something that is no address of the web", () => {
    expect(readDocs('x = { url: "/logo.png" }; y = { url: "/a.css" }; z = { url: "javascript:void(0)" }; w = { url: "mailto:a@shop.test" }', PAGE).links).toEqual([]);
    expect(readDocs("<a href='/openapi.json'>the file</a> curl: 'none'", PAGE).links).toEqual([]);
  });

  it("the scripts that set the page up are named, and the bundles of the viewer are not", () => {
    const html = '<script src="./swagger-ui-bundle.js"></script><script src="./swagger-ui-standalone-preset.js"></script><script src="./swagger-ui-init.js"></script><script src="/static/swagger-initializer.js"></script><script src="/app.min.js"></script>';
    expect(readDocs(html, PAGE).scripts).toEqual(["http://shop.test/api-docs/swagger-ui-init.js", "http://shop.test/static/swagger-initializer.js"]);
    expect(readDocs(html, PAGE, "script").scripts).toEqual([]);
    const many = Array.from({ length: 9 }, (_, n) => `<script src="/config-${n}.js"></script>`).join("");
    expect(readDocs(many, PAGE).scripts).toHaveLength(MOST_SCRIPTS_OF_A_PAGE);
  });
});

describe("where the paths of a specification out of a page are", () => {
  const origin = "http://shop.test";

  it("Swagger 2 names a base path", () => {
    expect(baseOf({ swagger: "2.0", basePath: "/v1/", paths: {} }, origin)).toBe("http://shop.test/v1");
    expect(baseOf({ swagger: "2.0", basePath: "/", paths: {} }, origin)).toBe(origin);
    expect(baseOf({ swagger: "2.0", paths: {} }, origin)).toBe(origin);
  });

  it("OpenAPI 3 names servers: the first on the registered origin, and never one somewhere else", () => {
    expect(baseOf(SPEC, origin)).toBe("http://shop.test/b2b/v2");
    expect(baseOf({ ...SPEC, servers: [{ url: "https://api.elsewhere.example/v9" }, { url: "http://shop.test/api/" }] }, origin)).toBe("http://shop.test/api");
    expect(baseOf({ ...SPEC, servers: [{ url: "https://api.elsewhere.example/v9" }] }, origin)).toBe(origin);
    expect(baseOf({ ...SPEC, servers: [{ url: "https://{tenant}.shop.test/v1" }, "nonsense", { url: 7 }] }, origin)).toBe(origin);
    expect(baseOf({ ...SPEC, servers: undefined }, origin)).toBe(origin);
  });

  it("only what is read with GET is counted", () => {
    expect(getOperations(SPEC)).toBe(1);
    expect(getOperations({ openapi: "3.0.0", paths: { "/orders": { post: {} } } })).toBe(0);
    expect(getOperations({ openapi: "3.0.0" })).toBe(0);
  });
});

describe("schemathesis is handed a specification out of a page as a file", () => {
  it("with the address its paths are under, and still only GET through the proxy", () => {
    const { cmd } = schemathesisCommand({ base: "http://localhost:4393/b2b/v2", origin: "http://localhost:4393", proxyUrl: "http://egress:8080" });
    expect(cmd[0]).toContain(`schemathesis run ${SPEC_FILE} --url 'http://localhost:4393/b2b/v2'`);
    expect(cmd[0]).not.toContain("--origin");
    expect(cmd[0]).toContain("--include-method GET");
    expect(cmd[0]).toContain("--proxy 'http://egress:8080'");
  });

  it("an address or a file, and never both or neither", () => {
    expect(() => schemathesisCommand({ origin: "http://localhost:4393", proxyUrl: "http://egress:8080" })).toThrow();
    expect(() => schemathesisCommand({ specUrl: "http://localhost:4393/o.json", base: "http://localhost:4393", origin: "http://localhost:4393", proxyUrl: "http://egress:8080" })).toThrow();
    expect(() => schemathesisCommand({ base: "http://localhost:4393/v1'; id; '", origin: "http://localhost:4393", proxyUrl: "http://egress:8080" })).toThrow();
  });
});
