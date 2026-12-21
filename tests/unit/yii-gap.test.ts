import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type Reported, sameWeakness } from "@/lib/engine/same-weakness";
import { YII_GAP_RULE, type YiiGuarded, yiiGapDrafts, yiiGaps } from "@/lib/engine/yii-gap";
import { readSource } from "@/lib/scan/source-routes";
import { PLANTED_YII_GAPS, writeYiiGapRepo } from "../fixtures/yii-gap-repo.mjs";

/**
 * An action of a Yii 2 app that no filter checks the caller for (lib/engine/yii-gap.ts). The comparison
 * is pure, so the first part hands it actions. The second reads small repositories for how a filter is
 * written, and the last reads the planted folder the way a scan does and wants exactly the planted answers.
 */

const handler = (code = "{ return Order::findOne($id); }"): YiiGuarded["handler"] => ({ name: "app\\controllers\\OrderController::actionView", file: "controllers/OrderController.php", line: 9, snippet: "    public function actionView($id)", code, beyond: "", said: code });
const action = (route: string, over: Partial<YiiGuarded> = {}): YiiGuarded => ({ route, template: `/index.php?r=${route}`, methods: ["GET", "POST"], file: `controllers/${route.split("/").at(-2)}.php`, group: "", filters: [], left: [], guests: false, needs: [], builtin: null, handler: handler(), ...over });

describe("an action of Yii that no filter checks the caller for", () => {
  const list = action("order/index", { filters: ["AccessControl"] });

  it("is reported when it changes something and nothing in its code checks the caller", () => {
    const remove = action("order/remove", { methods: ["POST"], handler: handler("{ $this->findModel($id)->delete(); }") });
    const got = yiiGaps([list, remove]);
    expect(got).toMatchObject({ state: "compared", covered: 1, left: 1, unread: [] });
    expect(got.gaps).toEqual([{ action: remove, why: "changes", methods: ["POST"], used: ["AccessControl"], also: [] }]);
    // A form that one action shows and saves takes a GET too.
    expect(yiiGaps([list, action("order/edit", { handler: handler("{ if ($model->load($post) && $model->save()) { return 1; } }") })]).gaps[0]).toMatchObject({ why: "changes", methods: [] });
  });

  it("is reported, less surely, when it opens a record that the caller names", () => {
    const view = action("order/view", { needs: ["id"] });
    const got = yiiGaps([list, view]);
    expect(got.gaps).toMatchObject([{ action: view, why: "record" }]);
    expect(yiiGapDrafts(got.gaps)[0]).toMatchObject({ confidence: "low", severity: "medium" });
    // A list that anybody may read, with nothing named in the address, is not a record.
    expect(yiiGaps([list, action("order/all", { handler: handler("{ return Order::find()->all(); }") })]).gaps).toEqual([]);
  });

  it("is reported, less surely, when its controller names no filter in a module whose other controllers do", () => {
    const guarded = action("api/account/view", { group: "app\\modules\\api\\Module", filters: ["HttpBearerAuth"] });
    const version = action("api/lookup/version", { group: "app\\modules\\api\\Module", handler: handler("{ return '1'; }") });
    expect(yiiGaps([guarded, version]).gaps).toMatchObject([{ action: version, why: "beside", beside: guarded.template }]);
    // Not where a filter left it out by name: that was told to.
    expect(yiiGaps([guarded, { ...version, left: ["HttpBearerAuth names it in `optional`"] }]).gaps).toEqual([]);
    // And not among the pages of the application itself.
    expect(yiiGaps([list, action("site/about", { handler: handler("{ return 'about'; }") })]).gaps).toEqual([]);
  });

  it("is not reported when its code, a method that it calls or its controller asks who the caller is", () => {
    for (const code of ["{ if (Yii::$app->user->isGuest) { return $this->goHome(); } $m->save(); }", "{ if (!Yii::$app->user->can('removeOrder')) { throw new ForbiddenHttpException(); } $m->delete(); }", "{ $m = Order::findOne(['id' => $id, 'owner' => Yii::$app->user->id]); $m->delete(); }", "{ $m = Order::findOne(['owner' => \\Yii::$app->user->identity->id]); $m->save(); }", "{ $this->checkAccess('delete', $m); $m->delete(); }", "{ throw new UnauthorizedHttpException(); $m->save(); }"]) {
      expect(yiiGaps([list, action("order/remove", { handler: handler(code) })]).gaps, code).toEqual([]);
    }
  });

  it("is not reported when it must be open, is for guests, or proves a message of another system", () => {
    for (const route of ["site/login", "site/signup", "site/error", "site/captcha", "site/request-password-reset", "api/webhook/stripe", "payment/callback", "epos/notify", "api/v1/ping"]) expect(yiiGaps([list, action(route, { methods: ["POST"] })]).gaps, route).toEqual([]);
    expect(yiiGaps([list, action("site/enter", { methods: ["POST"], guests: true })]).gaps).toEqual([]);
    expect(yiiGaps([list, action("hook/receive", { methods: ["POST"], handler: handler("{ if (!hash_equals($a, $b)) { return; } $m->save(); }") })]).gaps).toEqual([]);
    expect(yiiGaps([list, action("payout/decision", { methods: ["POST"], handler: handler("{ if (Eps::getSignature($data) == $post['signature']) { $m->save(); } }") })]).gaps).toEqual([]);
    // An address that was retired: all it does is refuse.
    expect(yiiGaps([list, action("old/pay", { methods: ["POST"], handler: handler("{\n  throw new GoneHttpException('No longer here.');\n}") })]).gaps).toEqual([]);
  });

  it("says nothing of an action whose code is not in the source, and counts it", () => {
    expect(yiiGaps([list, action("order/remove", { methods: ["POST"], handler: null })])).toMatchObject({ gaps: [], unread: ["/index.php?r=order/remove"] });
  });

  it("compares nothing where no filter that checks the caller stands before any action", () => {
    expect(yiiGaps([])).toMatchObject({ state: "none" });
    expect(yiiGaps([action("order/remove", { methods: ["POST"] })])).toMatchObject({ state: "no-check", gaps: [], left: 1 });
  });

  it("what Yii brings along for one REST controller is one finding, by the action that weighs most", () => {
    const rest = (name: string, needs: string[] = []) => action(`api/tag/${name}`, { builtin: name, needs, file: "modules/api/controllers/TagController.php", group: "api", handler: handler("") });
    const got = yiiGaps([action("api/account/view", { group: "api", filters: ["HttpBearerAuth"] }), rest("index"), rest("view", ["id"]), rest("create"), rest("update", ["id"]), rest("delete", ["id"])]);
    expect(got.gaps).toHaveLength(1);
    expect(got.gaps[0]).toMatchObject({ why: "changes", also: ["api/tag/delete", "api/tag/index", "api/tag/update", "api/tag/view"] });
    expect(got.gaps[0]?.action.route).toBe("api/tag/create");
    expect(yiiGapDrafts(got.gaps)[0]?.description).toContain("The same holds for the other actions that Yii brings along for this controller: api/tag/delete, api/tag/index, api/tag/update, api/tag/view.");
  });
});

describe("how a Yii app says which filter stands before an action", () => {
  const root = mkdtempSync(path.join(tmpdir(), "qaphela-ygap-"));
  afterAll(() => rmSync(root, { recursive: true, force: true }));
  let n = 0;
  const read = async (files: Record<string, string>) => {
    const folder = path.join(root, String(n++));
    for (const [file, text] of Object.entries({ "composer.json": '{"require":{"yiisoft/yii2":"~2.0.50"}}', "config/web.php": "<?php\nreturn ['id' => 'shop', 'components' => ['request' => []]];", ...files })) {
      mkdirSync(path.dirname(path.join(folder, file)), { recursive: true });
      writeFileSync(path.join(folder, file), text);
    }
    return new Map(((await readSource(folder)).yiiGuarded ?? []).map((one) => [one.route, one]));
  };
  const controller = (behaviors: string, more = "", parent = "Controller") => `<?php\nnamespace app\\controllers;\nuse Yii;\nuse yii\\web\\Controller;\nuse yii\\filters\\AccessControl;\nuse yii\\filters\\VerbFilter;\nuse yii\\filters\\auth\\HttpBearerAuth;\nuse yii\\filters\\auth\\CompositeAuth;\nuse yii\\filters\\auth\\QueryParamAuth;\nclass OrderController extends ${parent} {\n  ${behaviors}\n  public function actionIndex() { return 1; }\n  public function actionView($id) { return 2; }\n  public function actionPay($id) { return 3; }\n  ${more}\n}`;
  const order = async (behaviors: string, more: Record<string, string> = {}, parent?: string) => read({ "controllers/OrderController.php": controller(behaviors, "", parent), ...more });

  it("AccessControl stands before every action, or only those that `only` names, and not those in `except`", async () => {
    const all = await order("public function behaviors() { return ['access' => ['class' => AccessControl::class, 'rules' => [['allow' => true, 'roles' => ['@']]]]]; }");
    expect([...all.values()].map((one) => one.filters)).toEqual([["AccessControl"], ["AccessControl"], ["AccessControl"]]);
    const only = await order("public function behaviors() { return ['access' => ['class' => AccessControl::className(), 'only' => ['pay'], 'rules' => [['allow' => true, 'roles' => ['@']]]]]; }");
    expect(only.get("order/pay")?.filters).toEqual(["AccessControl"]);
    expect(only.get("order/view")).toMatchObject({ filters: [], left: ["AccessControl does not name it in `only`"] });
    const except = await order("public function behaviors() { return ['access' => ['class' => 'yii\\filters\\AccessControl', 'except' => ['view'], 'rules' => [['allow' => true, 'roles' => ['@']]]]]; }");
    expect(except.get("order/view")).toMatchObject({ filters: [], left: ["AccessControl names it in `except`"] });
    expect(except.get("order/pay")?.filters).toEqual(["AccessControl"]);
  });

  it("a rule of AccessControl that lets everybody in leaves the action open, and one for guests says so", async () => {
    const got = await order("public function behaviors() { return ['access' => ['class' => AccessControl::class, 'rules' => [['allow' => true, 'actions' => ['view'], 'roles' => ['?']], ['allow' => true, 'actions' => ['index']], ['allow' => true, 'roles' => ['@']]]]]; }");
    expect(got.get("order/view")).toMatchObject({ filters: [], guests: true });
    expect(got.get("order/index")).toMatchObject({ filters: [], guests: false, left: ["AccessControl has a rule that lets everybody in"] });
    expect(got.get("order/pay")?.filters).toEqual(["AccessControl"]);
    // Rules that end without a word for the caller refuse, as Yii does.
    const none = await order("public function behaviors() { return ['access' => ['class' => AccessControl::class, 'rules' => [['allow' => true, 'actions' => ['pay'], 'roles' => ['admin']]]]]; }");
    expect([...none.values()].every((one) => one.filters.length === 1)).toBe(true);
  });

  it("a rule that a function decides, or a list that is not written out, counts as standing before the action", async () => {
    const callback = await order("public function behaviors() { return ['access' => ['class' => AccessControl::class, 'rules' => [['allow' => true, 'matchCallback' => function () { return true; }]]]]; }");
    expect(callback.get("order/view")?.filters).toEqual(["AccessControl"]);
    const unknown = await order("public function behaviors() { return ['access' => ['class' => AccessControl::class, 'except' => $this->open, 'rules' => [['allow' => true, 'roles' => ['@']]]]]; }");
    expect(unknown.get("order/view")?.filters).toEqual(["AccessControl"]);
  });

  it("a way to sign in for an API counts, with `optional` and `except`, written in the array or after it", async () => {
    const bearer = await order("public function behaviors() { $behaviors = parent::behaviors(); $behaviors['authenticator'] = ['class' => HttpBearerAuth::class, 'optional' => ['index']]; return $behaviors; }");
    expect(bearer.get("order/index")).toMatchObject({ filters: [], left: ["HttpBearerAuth names it in `optional`"] });
    expect(bearer.get("order/view")?.filters).toEqual(["HttpBearerAuth"]);
    const apart = await order("public function behaviors() { $b = parent::behaviors(); $b['authenticator']['class'] = HttpBearerAuth::class; $b['authenticator']['except'] = ['view']; return $b; }");
    expect(apart.get("order/view")?.filters).toEqual([]);
    expect(apart.get("order/pay")?.filters).toEqual(["HttpBearerAuth"]);
    // Several ways in one filter are one filter, with the lists of the outer one.
    const several = await order("public function behaviors() { return ['authenticator' => ['class' => CompositeAuth::class, 'except' => ['index'], 'authMethods' => [HttpBearerAuth::class, ['class' => QueryParamAuth::class]]]]; }");
    expect(several.get("order/index")?.filters).toEqual([]);
    expect(several.get("order/pay")?.filters).toEqual(["CompositeAuth"]);
  });

  it("filters that are not about the caller do not count", async () => {
    const got = await order("public function behaviors() { return ['verbs' => ['class' => VerbFilter::class, 'actions' => ['pay' => ['POST']]], 'cors' => ['class' => \\yii\\filters\\Cors::class], 'rate' => ['class' => \\yii\\filters\\RateLimiter::class]]; }");
    expect([...got.values()].flatMap((one) => one.filters)).toEqual([]);
    expect(got.get("order/pay")?.methods).toEqual(["POST"]);
  });

  it("the filters of what a controller extends count where it asks for them, and its own check before every action", async () => {
    const base = { "controllers/BaseController.php": "<?php\nnamespace app\\controllers;\nuse yii\\filters\\AccessControl;\nabstract class BaseController extends \\yii\\web\\Controller {\n  public function behaviors() { return ['access' => ['class' => AccessControl::class, 'rules' => [['allow' => true, 'roles' => ['@']]]]]; }\n}" };
    expect((await order("", base, "BaseController")).get("order/view")?.filters).toEqual(["AccessControl"]);
    expect((await order("public function behaviors() { return array_merge(parent::behaviors(), []); }", base, "BaseController")).get("order/view")?.filters).toEqual(["AccessControl"]);
    // A controller that writes its own list without asking for the other has only its own.
    expect((await order("public function behaviors() { return []; }", base, "BaseController")).get("order/view")?.filters).toEqual([]);
    const own = await order("public function beforeAction($action) { if (Yii::$app->user->isGuest) { throw new \\yii\\web\\ForbiddenHttpException(); } return parent::beforeAction($action); }");
    expect(own.get("order/view")?.filters).toEqual(["beforeAction of OrderController"]);
  });

  it("a filter of a module or of the whole application stands before the actions below it, but for its exceptions", async () => {
    const app = await read({
      "config/web.php": "<?php\nreturn ['id' => 'shop', 'components' => ['request' => []], 'as access' => ['class' => 'yii\\filters\\AccessControl', 'except' => ['site/*', 'order/index'], 'rules' => [['allow' => true, 'roles' => ['@']]]]];",
      "controllers/OrderController.php": controller(""),
      "controllers/SiteController.php": "<?php\nnamespace app\\controllers;\nclass SiteController extends \\yii\\web\\Controller {\n  public function actionIndex() { return 1; }\n}",
    });
    expect(app.get("order/view")?.filters).toEqual(["AccessControl"]);
    expect(app.get("order/index")?.filters).toEqual([]);
    expect(app.get("site/index")?.filters).toEqual([]);
    const inModule = await read({
      "config/web.php": "<?php\nreturn ['id' => 'shop', 'modules' => ['back' => ['class' => 'app\\modules\\back\\Module']], 'components' => ['request' => []]];",
      "modules/back/Module.php": "<?php\nnamespace app\\modules\\back;\nuse yii\\filters\\AccessControl;\nclass Module extends \\yii\\base\\Module {\n  public function behaviors() { return ['access' => ['class' => AccessControl::class, 'rules' => [['allow' => true, 'roles' => ['admin']]]]]; }\n}",
      "modules/back/controllers/UserController.php": "<?php\nnamespace app\\modules\\back\\controllers;\nclass UserController extends \\yii\\web\\Controller {\n  public function actionDrop($id) { return 1; }\n}",
    });
    expect(inModule.get("back/user/drop")).toMatchObject({ filters: ["AccessControl"], group: "app\\modules\\back\\Module" });
  });

  it("an action is read with its address, what it needs, where it is written, and one step into what it calls", async () => {
    const got = await read({ "controllers/OrderController.php": controller("", "public function actionDrop($id) { return $this->findMine($id)->delete(); }\n  protected function findMine($id) { return Order::findOne(['id' => $id, 'owner' => Yii::$app->user->id]); }") });
    const drop = got.get("order/drop");
    expect(drop).toMatchObject({ template: "/index.php?r=order/drop&id={id}", needs: ["id"], file: "controllers/OrderController.php", builtin: null });
    expect(drop?.handler).toMatchObject({ name: "app\\controllers\\OrderController::actionDrop", file: "controllers/OrderController.php", line: 15 });
    expect(drop?.handler?.code).toContain("user->id");
    expect(drop?.handler?.snippet).toContain("public function actionDrop($id)");
  });

  it("what a REST controller brings along is there only while `actions()` hands on what its parent gave", async () => {
    const rest = (body: string) => `<?php\nnamespace app\\controllers;\nclass TagController extends \\yii\\rest\\ActiveController {\n  public $modelClass = 'app\\models\\Tag';\n  ${body}\n}`;
    const names = async (body: string) => [...(await read({ "controllers/TagController.php": rest(body) })).keys()].filter((route) => route.startsWith("tag/")).sort();
    expect(await names("")).toEqual(["tag/create", "tag/delete", "tag/index", "tag/update", "tag/view"]);
    // A list of its own, with nothing of the parent in it: the five are gone.
    expect(await names("public function actions() { return ['notify' => ['class' => 'app\\actions\\NotifyAction']]; }")).toEqual(["tag/notify"]);
    // The parent's list with two taken out by name.
    expect(await names("public function actions() { $actions = parent::actions(); unset($actions['delete'], $actions['create']); return $actions; }")).toEqual(["tag/index", "tag/update", "tag/view"]);
  });
});

describe("on the planted Yii source, read the way a scan reads it", () => {
  let root = "";
  let guarded: YiiGuarded[] = [];
  beforeAll(async () => {
    root = writeYiiGapRepo(mkdtempSync(path.join(tmpdir(), "qaphela-ygap-planted-")));
    guarded = (await readSource(root)).yiiGuarded ?? [];
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it("exactly the planted actions are reported, each with its file, its line and how sure the rule is", () => {
    const result = yiiGaps(guarded);
    expect(result).toMatchObject({ state: "compared", unread: [] });
    expect(result.gaps.map((gap) => ({ route: gap.action.route, file: gap.action.handler?.file, line: gap.action.handler?.line, why: gap.why }))).toEqual(PLANTED_YII_GAPS.map(({ route, file, line, why }) => ({ route, file, line, why })));
    const drafts = yiiGapDrafts(result.gaps);
    expect(drafts.map((one) => one.confidence)).toEqual(PLANTED_YII_GAPS.map((one) => one.confidence));
    const clid = drafts.find((one) => one.title.includes("api/lookup/clid"));
    expect(clid).toMatchObject({ tool: "routes", ruleId: YII_GAP_RULE, category: "access_control", cwe: "CWE-862", severity: "medium", title: "No filter checks the caller for api/lookup/clid: modules/api/controllers/LookupController.php" });
    expect(clid?.description).toContain("The pages of this application check who the caller is with filters: AccessControl, HttpBearerAuth. No such filter stands before api/lookup/clid, answered by app\\modules\\api\\controllers\\LookupController::actionClid at /index.php?r=api/lookup/clid&organisation={organisation}&clid={clid}. Neither its controller, nor a module it lives in, nor the configuration names such a filter for it. It opens a record that the caller names in the address (organisation, clid).");
    expect(clid?.evidence).toMatchObject({ kind: "code", path: "modules/api/controllers/LookupController.php", startLine: 10 });
    expect(JSON.stringify(clid?.evidence)).toContain("public function actionClid");
    expect(drafts.find((one) => one.title.includes("invoice/pdf"))?.description).toContain("Left out by name: AccessControl names it in `except`.");
    expect(drafts.find((one) => one.title.includes("invoice/preview"))?.description).toContain("Left out by name: AccessControl has a rule that lets everybody in.");
    for (const draft of drafts) expect(draft.verification).toBeUndefined();
    expect(new Set(drafts.map((one) => one.fingerprint)).size).toBe(drafts.length);
  });

  it("the safe twins and the pages that are open on purpose are counted and not reported", () => {
    const by = new Map(guarded.map((one) => [one.route, one]));
    expect(by.get("invoice/share")).toMatchObject({ filters: [], left: ["AccessControl names it in `except`"] });
    expect(by.get("note/mine")?.filters).toEqual([]);
    expect(by.get("api/hook/receive")?.filters).toEqual([]);
    expect(by.get("api/account/view")?.filters).toEqual(["HttpBearerAuth"]);
    expect(by.get("api/account/ping")).toMatchObject({ filters: [], left: ["HttpBearerAuth names it in `optional`"] });
    expect(by.get("site/profile")?.filters).toEqual(["AccessControl"]);
    expect(by.get("site/index")?.filters).toEqual([]);
  });

  it("is joined to no other finding as the same weakness", () => {
    const reported: Reported[] = [
      { id: "a", rules: [{ tool: "routes", ruleId: YII_GAP_RULE }], location: { kind: "file", value: "controllers/NoteController.php", line: 14 }, createdAt: 1, lastSeenAt: 1 },
      { id: "b", rules: [{ tool: "opengrep", ruleId: "opengrep:php-sql-joined" }], location: { kind: "file", value: "controllers/NoteController.php", line: 14 }, createdAt: 1, lastSeenAt: 1 },
    ];
    expect(sameWeakness(reported)).toEqual([]);
  });
});
