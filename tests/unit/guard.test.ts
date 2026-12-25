import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { fitChanges } from "@/lib/engine/source-changes";
import { readSource } from "@/lib/scan/source-routes";
import { actionLabel, type SourceChange, sourceReason, visitorLabel } from "@/scanner-images/egress-proxy/guard";
import { guardReason, visitorGuardReason } from "@/scanner-images/egress-proxy/identity";
import { createEgressProxy, DENIED_HEADER, headerReason, type ProxyLogEntry, REASON_HEADER, shownReason } from "@/scanner-images/egress-proxy/proxy";
import { ACCESS_SOURCE, createAccessApp } from "../fixtures/access-app.mjs";

describe("action words in other languages", () => {
  it("refuses addresses that say it, with or without accents, encoded or not", () => {
    for (const address of [
      "/bestellung/7/loeschen", "/bestellung/7/l%C3%B6schen", "/konto/kuendigen", "/bestelling/7/verwijderen", "/bestelling/annuleren", "/faktuur/7/skrap", "/rekening/kanselleer",
      "/commande/7/supprimer", "/compte/d%C3%A9sactiver", "/pedido/7/eliminar", "/pedido/cancelar", "/conta/excluir", "/ordine/7/elimina", "/ordine?azione=annulla",
      "/%D0%B7%D0%B0%D0%BA%D0%B0%D0%B7/%D1%83%D0%B4%D0%B0%D0%BB%D0%B8%D1%82%D1%8C", "/%E8%AE%A2%E5%8D%95/%E5%88%A0%E9%99%A4", "/orders/%64elete", "/orders/delete/%zz", "/orders/d%C3%A9lete",
    ]) {
      expect(guardReason(address), address).not.toBeNull();
      expect(visitorGuardReason(address), address).not.toBeNull();
    }
    for (const address of ["/abmelden", "/deconnexion", "/salir", "/cerrar-sesion", "/teken-uit"]) expect(guardReason(address), address).not.toBeNull();
  });
  it("lets everyday addresses through", () => {
    for (const address of ["/wissen/artikel", "/aktiva", "/blog/elimination-diet", "/produkte/loeschpapier", "/commandes", "/pedidos/7", "/ayuda", "/annulation-et-retours", "/orders/7", "/%E8%AE%A2%E5%8D%95/7", "/activa", "/about"]) {
      expect(guardReason(address), address).toBeNull();
      expect(visitorGuardReason(address), address).toBeNull();
    }
  });
});

describe("what a link says", () => {
  it("counts for a visitor too, in any of the languages", () => {
    for (const label of ["Delete order", "Remove", "Diese Bestellung löschen", "Verwijderen", "Skrap faktuur", "Supprimer", "Eliminar pedido", "Excluir", "Annulla ordine", "Удалить", "删除", "削除", "حذف"]) {
      expect(actionLabel(label), label).toBe(true);
      expect(visitorLabel(label), label).toBe(true);
    }
  });
  it("does not count where a visitor changes nothing with it", () => {
    for (const label of ["Log out", "Abmelden", "Cancel", "Reset", "Abbrechen", "Reset password", "Passwort zurücksetzen"]) expect(visitorLabel(label), label).toBe(false);
    expect(actionLabel("Log out")).toBe(true);
  });
  it("leaves ordinary links alone", () => {
    for (const label of ["Orders", "About us", "Refund policy", "How to cancel your order within thirty days", "Our welcome offer", "Wissen", "Aktuelles", "Mes commandes", "Contact", "Read more", "Deleted scenes"]) {
      expect(actionLabel(label), label).toBe(false);
      expect(visitorLabel(label), label).toBe(false);
    }
  });
});

describe("scanner probes that change nothing on any application", () => {
  const month = `/?${["month", "page_id", "password", "terms", "token", "type", "unsubscribe_token", "year"].map((name) => `${name}=%27%3E%22%3Csvg%2Fonload=confirm%28%27${name}%27%29%3E`).join("&")}`;
  const file = "/admin/File/DownloadFile?filePath=wwwroot/..././/..././/..././/..././/..././/..././/..././/..././etc/passwd&delete=0";
  const probes = [month, file, "/glpi/plugins/barcode/front/send.php?file=../../../../../../../../etc/passwd", "/metrics/ActiveStorage::PurgeJob?period=%22%3E%3Cimg/src/onerror=alert(document.domain)%3E", "/wp-content/plugins/disable-comments/readme.txt"];
  it("are let through for a visitor, and never while signed in", () => {
    for (const address of probes) {
      expect(visitorGuardReason(address), address).toBeNull();
      expect(guardReason(address), address).not.toBeNull();
    }
  });
  it("and nothing that only looks like them", () => {
    for (const address of [
      file.replace("delete=0", "delete=1"), `${file}&delete=1`, `${month}&action=delete`, "/?unsubscribe_token=7", "/glpi/plugins/barcode/front/send.php", "/send.php?file=../../../../../../../../etc/passwd",
      "/metrics/ActiveStorage::PurgeJob", "/wp-content/plugins/disable-comments/", "/wp-content/plugins/disable-comments/readme.txt?x=1", "/wp-content/plugins/disable-comments/readme.txt/", "/wp-content/plugins/a/delete/readme.txt",
      "/wp-content/plugins/whizz/plugins/delete-plugin.php", "/delete/readme.txt", "/x/wp-content/plugins/disable-comments/readme.txt",
    ]) expect(visitorGuardReason(address), address).not.toBeNull();
  });
});

describe("routes that the source says change something", () => {
  const changes: SourceChange[] = [
    { route: "/offers/{id}", why: "db.insert(trials) in lib/offers.ts", except: [{ route: "/offers/list" }] },
    { route: "/hook/{rest}", rest: "some", why: "x" },
    { route: "/wiki/{rest}", rest: "any", why: "x" },
  ];
  it("are refused however the address is written", () => {
    for (const address of ["/offers/7", "/offers/7?a=1", "/Offers/7/", "//offers//7", "/%6Fffers/7", "/x/../offers/7", "/x/%2e%2e/offers/7", "/offers%2F7", "/offers/LIST", "/hook/a", "/hook/a/b", "/wiki", "/wiki/a/b"]) expect(sourceReason(changes, address), address).toMatch(/^its source changes something/);
  });
  it("and nothing beside them", () => {
    for (const address of ["/", "/offers", "/offers/list", "/offers/7/terms", "/hook", "/other/7", "/?next=/offers/7"]) expect(sourceReason(changes, address), address).toBeNull();
  });
  it("fit in what the proxy can be given, and only get stricter, or the scan does not start", () => {
    const many = (n: number): SourceChange[] => Array.from({ length: n }, (_, i) => ({ route: `/r${i}`, rest: "some", why: "db.update in lib/some/long/path.ts", except: [{ route: `/r${i}/list` }] }));
    expect(fitChanges(many(3))).toEqual(many(3));
    for (const n of [900, 1300]) {
      const fitted = fitChanges(many(n));
      expect(fitted.map((one) => [one.route, one.rest])).toEqual(many(n).map((one) => [one.route, one.rest]));
      expect(fitted.some((one) => one.except)).toBe(false);
      expect(JSON.stringify(fitted).length).toBeLessThanOrEqual(90_000);
    }
    expect(() => fitChanges(many(5000))).toThrow(/the scan was not started/);
  });
});

describe("the guard in front of a real application, for a visitor", () => {
  const root = mkdtempSync(path.join(tmpdir(), "qaphela-guard-"));
  const servers: http.Server[] = [];
  afterAll(() => {
    rmSync(root, { recursive: true, force: true });
    for (const server of servers) {
      server.closeAllConnections();
      server.close();
    }
  });
  const listen = (server: http.Server) => {
    servers.push(server);
    return new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
  };
  const open = (proxy: number, port: number, address: string) =>
    new Promise<number>((resolve, reject) => {
      http.get({ host: "127.0.0.1", port: proxy, path: `http://127.0.0.1:${port}${address}`, headers: { host: `127.0.0.1:${port}`, "accept-encoding": "gzip" }, agent: false }, (res) => res.resume().on("end", () => resolve(res.statusCode ?? 0))).on("error", reject);
    });

  const answer = (proxy: number, port: number, address: string) =>
    new Promise<{ body: string; headers: http.IncomingHttpHeaders }>((resolve, reject) => {
      http
        .get({ host: "127.0.0.1", port: proxy, path: `http://127.0.0.1:${port}${address}`, headers: { host: `127.0.0.1:${port}` }, agent: false }, (res) => {
          let body = "";
          res.setEncoding("utf8").on("data", (chunk: string) => (body += chunk)).on("end", () => resolve({ body, headers: res.headers }));
        })
        .on("error", reject);
    });

  it("says a reason in an answer without what the source names, and keeps every other reason whole", () => {
    expect(shownReason("not opened: its source changes something ($model->save in frontend/controllers/OrderController.php)")).toBe("not opened: its source changes something; the log of the scan says where");
    expect(shownReason("not opened: its source says that what is sent there leaves the application (mail() in common/Mailer.php)")).toBe("not opened: its source says that what is sent there leaves the application; the log of the scan says where");
    expect(shownReason('not opened: its link says "Reset (all)"')).toBe('not opened: its link says "Reset (all)"');
    expect(shownReason("method not allowed by this profile: POST")).toBe("method not allowed by this profile: POST");
    expect(headerReason("a\r\nb: c \u00e9\u4e2d")).toBe("a??b: c ??");
    expect(headerReason("x".repeat(900))).toHaveLength(600);
  });

  it("opens every harmless link and none of the three that change something", async () => {
    for (const [file, text] of Object.entries(ACCESS_SOURCE)) {
      mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
      writeFileSync(path.join(root, file), text);
    }
    const app = createAccessApp(0);
    const port = await listen(app);
    // A compressed page could not be read for its links.
    const encodings = new Set<unknown>();
    app.on("request", (req: http.IncomingMessage) => encodings.add(req.headers["accept-encoding"]));
    const { changes } = await readSource(root);
    expect(changes).toEqual([
      { route: "/offers/end", why: "db.delete(trials) in app/offers/end/page.tsx" },
      { route: "/offers/welcome", why: "db.insert(trials) in lib/offers.ts" },
    ]);
    const log: ProxyLogEntry[] = [];
    const proxy = await listen(createEgressProxy({ allow: [{ host: "127.0.0.1", port }], sourceChanges: changes }, (entry) => log.push(entry), undefined, { learned: new Map() }));
    for (const [address, status] of [["/", 200], ["/about", 200], ["/offers/welcome", 403], ["/n/7", 403], ["/n/8", 403]] as const) expect(await open(proxy, port, address), address).toBe(status);
    expect(app.planted.opened).toEqual([]);
    expect(log.filter((entry) => entry.decision === "deny").map((entry) => entry.reason)).toEqual([expect.stringContaining("db.insert(trials) in lib/offers.ts"), expect.stringContaining("Delete this note"), expect.stringContaining("Notiz löschen")]);

    expect([...encodings]).toEqual(["identity"]);

    // The answer of a refusal names no file and no call of the source: a crawler reads those out of a text as links
    // and asks the target for them. The whole reason is in the log, and in a header for our own steps.
    const refusal = await answer(proxy, port, "/offers/welcome");
    expect(refusal.body).toBe("Qaphela egress proxy: refused (not opened: its source changes something; the log of the scan says where)");
    expect(refusal.body).not.toMatch(/lib\/offers|\.ts|db\.insert/);
    expect(refusal.headers[DENIED_HEADER]).toBe("denied");
    expect(refusal.headers[REASON_HEADER]).toBe("not opened: its source changes something (db.insert(trials) in lib/offers.ts)");
    // A reason that the source has no part in is said as before, and a header carries one plain line whatever a link was called.
    const named = await answer(proxy, port, "/n/8");
    expect(named.body).toContain("Notiz l");
    expect(named.headers[REASON_HEADER]).toMatch(/^not opened: its link says "Notiz l\?schen"$/);

    // What the source says goes before the probes that are let through by their address.
    const probe = "/wp-content/plugins/disable-comments/readme.txt";
    const strict = await listen(createEgressProxy({ allow: [{ host: "127.0.0.1", port }], sourceChanges: [{ route: "/wp-content/{rest}", rest: "some", why: "x" }] }, () => {}));
    expect(await open(proxy, port, probe)).toBe(200);
    expect(await open(strict, port, probe)).toBe(403);

    // Without the source, the one with the harmless name is opened. That is the limit the scan page states.
    const blind = await listen(createEgressProxy({ allow: [{ host: "127.0.0.1", port }] }, () => {}, undefined, { learned: new Map() }));
    expect(await open(blind, port, "/")).toBe(200);
    expect(await open(blind, port, "/offers/welcome")).toBe(200);
    expect(await open(blind, port, "/n/7")).toBe(403);
    expect(app.planted.opened).toEqual(["/offers/welcome"]);
  });
});
