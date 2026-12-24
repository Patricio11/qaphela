import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { routeOf } from "@/lib/engine/access-parts";
import { pageTemplate, routeTemplate } from "@/lib/engine/fingerprint";
import { maskPhp } from "@/lib/engine/php-source";
import { matchesTemplate } from "@/lib/engine/routes";
import { fitChanges, mayAllow } from "@/lib/engine/source-changes";
import { withoutPosts } from "@/lib/engine/yii-changes";
import { summariseSource } from "@/lib/scan/run-scan";
import { readSource } from "@/lib/scan/source-routes";
import { sourceSentences } from "@/lib/scan/source-sentences";
import { sendReason, type SourceChange, sourceReason } from "@/scanner-images/egress-proxy/guard";

/** The pages of a Yii 2 app and what they change on a GET. Every case is a small repository on disk. */

const root = mkdtempSync(path.join(tmpdir(), "qaphela-yii-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
let n = 0;
const config = (more: string, components = "") => `<?php\n$config = ['id' => 'shop', ${more} 'components' => ['request' => [], ${components}]];\nreturn $config;`;
function repo(files: Record<string, string>): string {
  const folder = path.join(root, String(n++));
  for (const [file, text] of Object.entries({ "composer.json": '{"require":{"yiisoft/yii2":"~2.0.50"}}', "config/web.php": config(""), ...files })) {
    mkdirSync(path.dirname(path.join(folder, file)), { recursive: true });
    writeFileSync(path.join(folder, file), text);
  }
  return folder;
}
const pretty = (rules = "", more = "") => ({ "config/web.php": config(more, `'urlManager' => ['enablePrettyUrl' => true, 'rules' => [${rules}]],`) });
const read = (files: Record<string, string>, ...more: [allowances?: Parameters<typeof readSource>[1], path?: string]) => readSource(repo(files), ...more);
const php = (space: string, body: string) => `<?php\nnamespace ${space};\nuse Yii;\nuse app\\models\\Order;\nuse yii\\web\\Controller;\nuse yii\\filters\\VerbFilter;\n${body}\n`;
const controller = (name: string, body: string, space = "app\\controllers") => php(space, `class ${name}Controller extends Controller\n{\n${body}\n}`);
const MODEL = { "models/Order.php": php("app\\models", "class Order extends \\yii\\db\\ActiveRecord {\n  public function seal() { $this->sealed = 1; return $this->save(); }\n  public function total() { return 1; }\n}") };
/** What is found for one action behind `order/look`. */
const look = async (body: string, more: Record<string, string> = {}, around = "") => {
  const { places } = await read({ "controllers/OrderController.php": controller("Order", `${around}\npublic function actionLook($id = 1) {\n${body}\n}`), ...MODEL, ...more });
  return [...new Set(places.flatMap((one) => one.writes))].join(", ") || null;
};
const HERE = " in controllers/OrderController.php";
const POST = "Yii::$app->request->post()";
const list = (reading: Awaited<ReturnType<typeof readSource>>) => reading.routes.map((one) => `${one.methods.join("|")} ${one.template}`);
const SAVES = "Order::deleteAll();";

describe("what a form of a Yii app does when it is sent", () => {
  const files = {
    ...MODEL,
    "components/Gateway.php": php("app\\components", "class Gateway {\n  public function ask($what) { $ch = curl_init('https://provider.example/' . $what); curl_setopt($ch, CURLOPT_POST, 1); return curl_exec($ch); }\n}"),
    "controllers/OrderController.php": controller(
      "Order",
      [
        "public function actionLook($id = 1) { return $this->render('look'); }",
        `public function actionSave() { $model = new Order(); if ($model->load(${POST}) && $model->save()) { return $this->redirect(['look']); } return $this->render('look'); }`,
        "public function actionTell() { if (Yii::$app->request->isPost) { Yii::$app->mailer->compose()->setTo('a@b.example')->send(); } return $this->render('look'); }",
        `public function actionSettle() { $model = new Order(); if ($model->load(${POST})) { (new \\app\\components\\Gateway())->ask('settle'); } return $this->render('look'); }`,
      ].join("\n"),
    ),
    "views/order/look.php": "<p>look</p>",
  };

  it("is read only where it is asked for, and keeps the routes that send a message or ask another system", async () => {
    const plain = await read(files);
    expect(plain.sends).toBeUndefined();
    // Opened, none of them changes anything: all of it stands behind a form.
    expect(plain.changes).toEqual([]);

    const { sends = [], changes } = await readSource(repo(files), [], "/", { sends: true });
    expect(changes).toEqual([]);
    expect(sendReason(sends, "/index.php?r=order/tell")).toContain("mail->send");
    expect(sendReason(sends, "/index.php?r=order/settle")).toContain("a request to another system");
    expect(sendReason(sends, "/order/settle")).not.toBeNull();
    // A row that is saved stays inside, and a page that only shows something sends nothing.
    for (const path of ["/index.php?r=order/save", "/index.php?r=order/look", "/order/look", "/"]) expect(sendReason(sends, path), path).toBeNull();
  });
});

describe("the pages of a Yii app", () => {
  it("are the actions of its controllers, by the names that Yii gives them", async () => {
    const reading = await read({
      "controllers/SiteController.php": controller("Site", "public function actions() { return ['error' => ['class' => 'yii\\web\\ErrorAction'], 'ping' => \\app\\actions\\Ping::class]; }\npublic function actionIndex() {}\npublic function actionSignUp() {}\npublic function act() {}\npublic function actionlow() {}\n// public function actionGone() {}"),
      "controllers/OrderItemController.php": controller("OrderItem", "public $defaultAction = 'list';\npublic function actionList() {}\npublic function actionView($id, int $line, $page = 1, Order $order) {}"),
      "controllers/admin/UserController.php": controller("User", "public function actionIndex() {}", "app\\controllers\\admin"),
      "controllers/BaseController.php": php("app\\controllers", "abstract class BaseController extends Controller { public function actionShared() {} }"),
      "controllers/NewsController.php": php("app\\controllers", "class NewsController extends BaseController { public function actionIndex() {} }"),
      "commands/CleanController.php": php("app\\commands", "class CleanController extends \\yii\\console\\Controller { public function actionIndex() {} }"),
    });
    expect(list(reading).sort()).toEqual(["GET|POST /", "GET|POST /index.php?r=admin/user/index", "GET|POST /index.php?r=news/index", "GET|POST /index.php?r=news/shared", "GET|POST /index.php?r=order-item/list", "GET|POST /index.php?r=order-item/view&id={id}&line={line}", "GET|POST /index.php?r=site/error", "GET|POST /index.php?r=site/index", "GET|POST /index.php?r=site/ping", "GET|POST /index.php?r=site/sign-up"]);
    expect(reading.yii).toMatchObject({ missed: [], elsewhere: 1, apps: [""] });
  });

  it("know modules, one in another, and those of packages", async () => {
    const reading = await read({
      "config/web.php": config("'modules' => ['back' => ['class' => \\app\\modules\\back\\Module::class, 'modules' => ['deep' => 'app\\\\modules\\\\deep\\\\Module']], 'forum' => ['class' => 'vendor\\forum\\Module']], 'controllerMap' => ['help' => 'app\\other\\AidController'],"),
      "modules/back/Module.php": php("app\\modules\\back", "class Module extends \\yii\\base\\Module { public $defaultRoute = 'home'; }"),
      "modules/back/controllers/HomeController.php": controller("Home", "public function actionIndex() {}", "app\\modules\\back\\controllers"),
      "modules/deep/Module.php": php("app\\modules\\deep", "class Module extends \\yii\\base\\Module { public $controllerNamespace = 'app\\modules\\deep\\pages'; }"),
      "modules/deep/pages/DiveController.php": controller("Dive", "public function actionGo() {}", "app\\modules\\deep\\pages"),
      "modules/lost/Module.php": php("app\\modules\\lost", "class Module extends \\yii\\base\\Module {}"),
      "modules/lost/controllers/KeyController.php": controller("Key", `public function actionTurn() { ${SAVES} }`, "app\\modules\\lost\\controllers"),
      "other/AidController.php": controller("Aid", "public function actionMe() {}", "app\\other"),
    });
    expect(list(reading).map((one) => one.split("r=")[1]).sort()).toEqual(["back/deep/dive/go", "back/home/index", "help/me", "{module}/key/turn"]);
    expect(reading.yii?.packages).toEqual(["forum (vendor\\forum\\Module)"]);
    expect(reading.yii?.missed).toEqual(["the module app\\modules\\lost\\Module, whose name in an address was not found"]);
    // Its name is not known, so every name is refused.
    expect(sourceReason(reading.changes, "/index.php?r=anything/key/turn")).not.toBeNull();
  });

  it("of several applications in one folder are all listed, and the page says so", async () => {
    const reading = await read({
      "frontend/config/main.php": config("'controllerNamespace' => 'frontend\\controllers',"),
      "backend/config/main.php": config("'controllerNamespace' => 'backend\\controllers',"),
      "frontend/controllers/SiteController.php": controller("Site", "public function actionIndex() {}", "frontend\\controllers"),
      "backend/controllers/SiteController.php": controller("Site", `public function actionIndex() { ${SAVES} }`, "backend\\controllers"),
    });
    expect(reading.yii?.apps).toEqual(["backend", "frontend"]);
    expect(reading.routes.every((one) => one.changes)).toBe(true);
    expect(sourceSentences(summariseSource(reading)).join(" ")).toContain("The folder holds 2 applications: backend, frontend.");
  });

  it("that only take a POST are not refused for a GET, and only where that is sure", async () => {
    const changes = async (behaviors: string) => (await read({ ...MODEL, "controllers/OrderController.php": controller("Order", `public function behaviors() { ${behaviors} }\npublic function actionDrop() { ${SAVES} }`) })).changes.length;
    const filter = (verbs: string) => `['class' => VerbFilter::class, 'actions' => [${verbs}]]`;
    for (const verbs of ["'drop' => ['POST']", "'drop' => ['post', 'delete']", "'*' => ['POST']"]) expect(await changes(`return ['verbs' => ${filter(verbs)}];`), verbs).toBe(0);
    expect(await changes("return array_merge(parent::behaviors(), ['verbs' => ['class' => 'yii\\filters\\VerbFilter', 'actions' => ['drop' => ['POST']]]]);")).toBe(0);
    for (const verbs of ["'drop' => ['GET', 'POST']", "'drop' => ['HEAD', 'POST']", "'other' => ['POST']", "'drop' => $verbs", "'drop' => ['POST', $more]", "'*' => ['POST'], 'drop' => ['GET']"]) expect(await changes(`return ['verbs' => ${filter(verbs)}];`), verbs).toBeGreaterThan(0);
    expect(await changes(`$b = ['verbs' => ${filter("'drop' => ['POST']")}]; unset($b['verbs']); return $b;`)).toBeGreaterThan(0);
    expect(await changes(`if (YII_DEBUG) { return ['verbs' => ${filter("'drop' => ['POST']")}]; } return [];`)).toBeGreaterThan(0);
  });

  it("of a REST controller keep the methods that Yii gives them", async () => {
    const rest = async (body: string) => (await read({ "controllers/UserController.php": php("app\\controllers", `class UserController extends \\yii\\rest\\ActiveController { public $modelClass = 'app\\models\\User'; ${body} }`) })).routes.filter((one) => one.changes).map((one) => one.template);
    expect(await rest("")).toEqual([]);
    // Without its filter, `user/delete` deletes on a GET too.
    expect(await rest("public function behaviors() { return []; }")).toEqual(["/index.php?r=user/create", "/index.php?r=user/delete&id={id}", "/index.php?r=user/update&id={id}"]);
    expect(await rest("protected function verbs() { $v = parent::verbs(); $v['delete'] = ['GET']; return $v; }")).toEqual(["/index.php?r=user/delete&id={id}"]);
  });
});

describe("the addresses of a Yii app", () => {
  const writes = { ...MODEL, "controllers/OrderController.php": controller("Order", `public function actionIndex() {}\npublic function actionExport() {}\npublic function actionSeal($id) { ${SAVES} }`) };
  it("are refused by the parameter that names the page, however it is written", async () => {
    const { changes } = await read(writes);
    for (const address of ["/index.php?r=order/seal&id=7", "/?r=order%2Fseal", "/index.php?id=7&r=order/seal", "/?r=/order/seal/", "/?%72=order/seal", "/?+r=order/seal", "/?r=order/index&r=order/seal", "/?r=ORDER/seal", "/x/index-test.php?r=order//seal", "/?r%00x=order/seal", "/index.php/order/seal", "/order/seal"]) expect(sourceReason(changes, address), address).toMatch(/Order::deleteAll/);
    for (const address of ["/", "/index.php", "/?r=order/index", "/?r=order", "/?q=order/seal", "/?r=order/seal/more", "/?order/seal", "/?R=order/seal"]) expect(sourceReason(changes, address), address).toBeNull();
  });
  it("keep that when the list is made shorter for the proxy", () => {
    const many = Array.from({ length: 900 }, (_, i): SourceChange => ({ route: `/order/seal${i}`, query: "r", why: "a long reason that is left out when there is no room for it any more, as here", except: [{ route: "/x" }] }));
    expect(fitChanges(many).every((one) => one.query === "r" && !one.except)).toBe(true);
  });
  it("of a page with a parameter of its own in the configuration", async () => {
    const { changes } = await read({ ...writes, "config/web.php": config("", "'urlManager' => ['routeParam' => 'page'],") });
    expect(sourceReason(changes, "/?page=order/seal")).not.toBeNull();
    expect(sourceReason(changes, "/?r=order/seal")).toBeNull();
  });
  it("of the front page, which every address has when a parameter names the page", async () => {
    const files = { ...MODEL, "controllers/SiteController.php": controller("Site", `public function actionIndex() { ${SAVES} }\npublic function actionAbout() {}`) };
    const plain = await read(files);
    for (const address of ["/", "/index.php", "/?r=", "/?r=site", "/?r=site/index", "/?x=1", "/?r=&r=site/about"]) expect(sourceReason(plain.changes, address), address).not.toBeNull();
    for (const address of ["/?r=site/about", "/index.php?r=site/about"]) expect(sourceReason(plain.changes, address), address).toBeNull();
    // With addresses of their own, the parameter names nothing.
    expect(sourceReason((await read({ ...files, ...pretty() })).changes, "/?r=site/about")).not.toBeNull();
  });
  it("below a folder are guarded there", async () => {
    const reading = await read(writes, [], "/apps/shop");
    expect(reading.routes.map((one) => one.template)).toContain("/apps/shop/index.php?r=order/seal&id={id}");
    for (const address of ["/apps/shop/?r=order/seal", "/apps/shop/index.php?r=order/seal", "/apps/shop/order/seal", "/apps/shop/index.php/order/seal"]) expect(sourceReason(reading.changes, address), address).not.toBeNull();
  });
  it("come from the URL rules, and stay guarded by their plain name", async () => {
    const at = async (rule: string) => (await read({ ...writes, ...pretty(rule) })).routes.filter((one) => one.changes).map((one) => `${one.template}${one.rest ? ` (${one.rest})` : ""}`);
    expect(await at("")).toEqual(["/order/seal?id={id}"]);
    expect(await at("'close/<id:\\d+>' => 'order/seal'")).toEqual(["/close/{id}"]);
    expect(await at("'<controller:[\\w-]+>/<id:\\d+>/<action:[\\w-]+>' => '<controller>/<action>'")).toEqual(["/order/{id}/seal"]);
    expect(await at("'<action:(index|export)>/<id>' => 'order/<action>'")).toEqual(["/order/seal?id={id}"]);
    // A parameter that takes one of a few words is spelled out, so that no other word is read as this rule's.
    expect(await at("'<kind:(shop|store)>/close/<id:\\d+>' => 'order/seal'")).toEqual(["/shop/close/{id}", "/store/close/{id}"]);
    expect(await at("['pattern' => 'close/<id>/<n>', 'route' => 'order/seal', 'defaults' => ['n' => 1], 'suffix' => '.html']")).toEqual(["/close/{id}", "/close/{id}/{n}"]);
    expect(await at("'GET,HEAD close/<id>' => 'order/seal'")).toEqual(["/close/{id}"]);
    expect(await at("'POST close/<id>' => 'order/seal'")).toEqual(["/order/seal?id={id}"]);
    expect(await at("'close/<id:.+>' => 'order/seal'")).toEqual(["/close/{id} (some)"]);
    expect(await at("'http://<x:\\w+>.example.com/close' => 'order/seal'")).toEqual(["/close?id={id}"]);
    expect(await at("'close' => 'order/seal', ['class' => 'yii\\web\\GroupUrlRule', 'prefix' => 'g', 'routePrefix' => 'order', 'rules' => ['end' => 'seal']]")).toEqual(["/close?id={id}", "/g/end?id={id}"]);
    const { changes } = await read({ ...writes, ...pretty("'close/<id:\\d+>' => 'order/seal'") });
    for (const address of ["/close/7", "/index.php/close/7", "/order/seal", "/?r=order/seal"]) expect(sourceReason(changes, address), address).not.toBeNull();
  });
  it("come from another file, with an ending, and from REST rules", async () => {
    const files = { ...writes, "config/web.php": config("", "'urlManager' => ['enablePrettyUrl' => true, 'enableStrictParsing' => true, 'suffix' => '.html', 'rules' => require __DIR__ . '/rules.php'],"), "config/rules.php": "<?php\nreturn array_merge(['close' => 'order/seal'], []);" };
    const reading = await read(files);
    expect(reading.routes.map((one) => one.template)).toContain("/close.html?id={id}");
    expect(reading.routes.some((one) => one.template.startsWith("/order/seal?"))).toBe(false);
    const rest = await read({ "controllers/BoxController.php": php("app\\controllers", "class BoxController extends \\yii\\rest\\ActiveController { public function actionFind() {} }"), ...pretty("['class' => 'yii\\rest\\UrlRule', 'controller' => ['box'], 'extraPatterns' => ['GET find' => 'find', 'POST find' => 'x']]") });
    expect(list(rest).filter((one) => one.startsWith("GET")).sort()).toEqual(["GET /boxes", "GET /boxes/{id}", "GET|POST /boxes/find"]);
  });
  it("that could not be understood are said, and make no exception", async () => {
    const reading = await read({ ...writes, ...pretty("['class' => 'app\\web\\OwnRule'], 'orders/export' => 'order/export', 'orders/<id>' => 'order/seal', 'gone' => 'no/where'") });
    expect(reading.yii?.missed).toEqual(["a URL rule of app\\web\\OwnRule in config/web.php", "the rule gone to no/where, for which no action was found"]);
    expect(sourceReason(reading.changes, "/orders/export")).not.toBeNull();
    expect(sourceSentences(summariseSource(reading)).join(" ")).toContain("Yii routes that were not fully understood: 2");
  });
  it("make an exception only for a rule that Yii comes to first, or a word where a number has to be", async () => {
    const reason = async (rules: string, address: string) => sourceReason((await read({ ...writes, ...pretty(rules) })).changes, address);
    expect(await reason("'orders/export' => 'order/export', 'orders/<id>' => 'order/seal'", "/orders/export")).toBeNull();
    expect(await reason("'orders/<id>' => 'order/seal', 'orders/export' => 'order/export'", "/orders/export")).not.toBeNull();
    expect(await reason("'order/<id:\\d+>' => 'order/seal'", "/order/export")).toBeNull();
    expect(await reason("'order/<id:\\w+>' => 'order/seal'", "/order/export")).not.toBeNull();
    expect(await reason("'order/<id:\\d+>' => 'order/seal'", "/order/7")).not.toBeNull();
  });
});

describe("what a Yii page changes when it is opened", () => {
  it("is seen in records, commands, mail, files, rights and the session", async () => {
    for (const [body, said] of [
      ["$order = Order::findOne($id); $order->save();", `$order->save${HERE}`],
      ["Order::updateAll(['a' => 1]);", `Order::updateAll${HERE}`],
      ["Order::findOne($id)->updateCounters(['n' => 1]);", `Order::updateCounters${HERE}`],
      ["Yii::$app->db->createCommand()->update('{{%order}}', ['a' => 1])->execute();", `DB::update(order)${HERE}`],
      ["Yii::$app->db->createCommand('DELETE FROM orders')->execute();", `SQL DELETE orders${HERE}`],
      ["Yii::$app->db->createCommand($sql)->execute();", `DB::execute${HERE}`],
      ["\\Yii::$app->mailer->compose('x')->setTo($a)->send();", `mail->send${HERE}`],
      ["Yii::$app->user->logout();", `Auth::logout${HERE}`],
      ["Yii::$app->authManager->assign($role, 1);", `authManager->assign${HERE}`],
      ["\\yii\\helpers\\FileHelper::removeDirectory($dir);", `FileHelper::removeDirectory${HERE}`],
      ["$a->link('items', $item);", `$a->link${HERE}`],
      ["$client->createRequest()->setMethod('DELETE')->send();", `a DELETE to another system${HERE}`],
      ["Order::findOne($id)->seal();", "$this->save in models/Order.php"],
      ["$this->close(); } private function close() { Order::findOne(1)->delete();", `Order::delete${HERE}`],
      ["return $this->runAction('shut'); } private function actionShut() { Order::deleteAll();", `Order::deleteAll${HERE}`],
      ["Yii::$app->user->identity->save();", `Yii::$app->identity->save${HERE}`],
    ]) expect(await look(body ?? ""), body).toContain(said);
  });
  it("and not in what only reads, or is kept for one visitor", async () => {
    for (const body of ["return Order::find()->where(['a' => 1])->all();", "Order::findOne($id)->total();", "Yii::$app->cache->delete('a'); Yii::$app->cache->flush();", "Yii::$app->session->remove('a'); Yii::$app->session->setFlash('a', 'b');", "Yii::$app->response->cookies->add($c); Yii::$app->response->send();", "Yii::$app->db->createCommand('SELECT 1')->queryAll();", "Yii::$app->response->sendFile('a');", "$html = 'DELETE your order'; // Order::deleteAll()", "return Html::a('x', ['delete']);"]) expect(await look(body), body).toBeNull();
  });
  it("is followed into components, jobs, widgets, views and layouts", async () => {
    const component = { "config/web.php": config("", "'till' => ['class' => \\app\\services\\Till::class],"), "services/Till.php": php("app\\services", "class Till extends \\yii\\base\\Component { public function ring() { Order::deleteAll(); } public function show() {} }") };
    expect(await look("Yii::$app->till->ring();", component)).toBe("Order::deleteAll in services/Till.php");
    expect(await look("Yii::$app->get('till')->ring();", component)).toBe("Order::deleteAll in services/Till.php");
    expect(await look("Yii::$app->till->show();", component)).toBeNull();
    const job = { "jobs/Pack.php": php("app\\jobs", "class Pack implements \\yii\\queue\\JobInterface { public function execute($queue) { Order::deleteAll(); } }") };
    expect(await look("Yii::$app->queue->push(new \\app\\jobs\\Pack());", job)).toBe("Order::deleteAll in jobs/Pack.php");
    expect(await look("$job = new \\app\\jobs\\Pack(); Yii::$app->queue->delay(5)->push($job);", job)).toBe("Order::deleteAll in jobs/Pack.php");
    const views = {
      "views/order/look.php": "<?php\nuse app\\widgets\\Count;\n/* @var $this */ ?>\n<p>Order::deleteAll()</p><?= Count::widget() ?><?= $this->render('_part') ?>",
      "views/order/_part.php": "<?php \\app\\models\\Order::updateAll([]); ?>",
      "widgets/Count.php": php("app\\widgets", "class Count extends \\yii\\base\\Widget { public function run() { Order::deleteAll(); return $this->render('count'); } }"),
      "widgets/views/count.php": "<?php unlink('a');",
      "views/layouts/main.php": "<?php rename('a', 'b');",
    };
    const all = await look("return $this->render('look');", views);
    for (const one of ["Order::updateAll in views/order/_part.php", "Order::deleteAll in widgets/Count.php", "unlink in widgets/views/count.php", "rename in views/layouts/main.php"]) expect(all).toContain(one);
    expect(all).not.toContain("deleteAll in views");
    expect(await look("return $this->renderPartial('look');", views)).not.toContain("layouts");
    expect(await look("return $this->render('look');", views, "public $layout = false;")).not.toContain("layouts");
  });
  it("counts for what runs before the page: the controller, filters, and the whole app", async () => {
    expect(await look("", {}, "public function beforeAction($a) { Order::deleteAll(); return true; }")).toBe(`Order::deleteAll${HERE}`);
    const gate = { "filters/Seen.php": php("app\\filters", "class Seen extends \\yii\\base\\ActionFilter { public function beforeAction($a) { Order::updateAll([]); return true; } }") };
    expect(await look("", gate, "public function behaviors() { return ['seen' => \\app\\filters\\Seen::class]; }")).toBe("Order::updateAll in filters/Seen.php");
    for (const [more, files, said] of [
      ["'bootstrap' => ['log', 'app\\filters\\Start'],", { "filters/Start.php": php("app\\filters", "class Start { public function bootstrap($app) { Order::deleteAll(); } }") }, "Order::deleteAll in filters/Start.php"],
      ["'on beforeRequest' => function ($event) { \\app\\models\\Order::deleteAll(); },", {}, "Order::deleteAll in config/web.php"],
      ["'as seen' => ['class' => 'app\\filters\\Seen'],", gate, "Order::updateAll in filters/Seen.php"],
    ] as [string, Record<string, string>, string][]) {
      const reading = await read({ ...MODEL, ...files, "config/web.php": config(more), "controllers/OrderController.php": controller("Order", "public function actionLook() {}") });
      expect(reading.places.flatMap((one) => one.writes), more).toContain(said);
      expect(sourceReason(reading.changes, "/anything")).not.toBeNull();
    }
  });
  it("of a module counts the pages that are listed, and guards their other names too", async () => {
    const reading = await read({ ...MODEL, "config/web.php": config("'modules' => ['club' => ['class' => \\app\\club\\Module::class]],"), "club/Module.php": php("app\\club", `class Module extends \\yii\\base\\Module { public function beforeAction($a) { ${SAVES} return true; } }`), "club/controllers/DefaultController.php": controller("Default", "public function actionIndex() {}\npublic function actionNews() {}", "app\\club\\controllers") });
    expect(reading.places.filter((one) => one.writes.length > 0).map((one) => [one.place, one.routes.length])).toEqual([["club/Module.php", 2]]);
    for (const address of ["/?r=club", "/?r=club/default", "/?r=club/default/news"]) expect(sourceReason(reading.changes, address), address).not.toBeNull();
  });
  it("may be allowed by a person when it adds or changes, and not when it takes away, pays or sends", () => {
    for (const write of ["$order->save in a.php", "Order::updateCounters in a.php", "$a->updateAttributes in a.php", "DB::update(order) in a.php", "DB::batchInsert(order) in a.php"]) expect(mayAllow(write), write).toBe(true);
    for (const write of ["Order::deleteAll in a.php", "$a->unlink in a.php", "$a->link in a.php", "mail->send in a.php", "DB::execute in a.php", "authManager->assign in a.php", "Auth::logout in a.php", "DB::delete(order) in a.php"]) expect(mayAllow(write), write).toBe(false);
  });
});

describe("a form that one action shows and saves", () => {
  const kept = (body: string, loads = true) => withoutPosts(maskPhp(`function x() {${body}}`, true), loads).code.includes("->gone(");
  it("changes nothing when it is only opened", () => {
    for (const body of [
      `if ($m->load(${POST}) && $m->gone()) { return 1; } return 2;`,
      "if ($m->load($this->request->post()) && $m->validate()) { $m->gone(); }",
      "if (Yii::$app->request->isPost) { $m->gone(); } else { $m->look(); }",
      "if (Yii::$app->request->getIsPost() && $x) $m->gone();",
      "if ($a && $m->load($_POST)) { $m->gone(); }",
      `$post = ${POST}; if ($m->load($post)) { $m->gone(); }`,
      `if ($post = ${POST}) { $m->gone(); }`,
      "if (isset($_POST['a'])) { $m->gone(); }",
      "if (!empty($_POST)) { $m->gone(); }",
      "if (Yii::$app->request->post('save')) { $m->gone(); }",
      `if (Model::loadMultiple($all, ${POST}) && $m->gone()) {}`,
      `return $m->load(${POST}) && $m->gone();`,
      "if (!Yii::$app->request->isPost) { throw new X(); } $m->gone();",
      "if (!Yii::$app->request->isPost || $x) { return 1; } $m->gone();",
      "if (Yii::$app->request->method !== 'POST') { return 1; } $m->gone();",
      `if (!$m->load(${POST})) { return $this->render('a'); } $m->gone();`,
      "if (Yii::$app->request->method === 'POST') { $m->gone(); }",
    ]) expect(kept(body), body).toBe(false);
  });
  it("and everything else in it still counts", () => {
    for (const body of [
      `$m->gone(); if ($m->load(${POST})) { }`,
      `if ($m->gone() && $m->load(${POST})) { }`,
      `if ($m->load(${POST}) || $x) { $m->gone(); }`,
      "if (Yii::$app->request->isPost && $a || $x) { $m->gone(); }",
      "if ($m->load(Yii::$app->request->get())) { $m->gone(); }",
      "if ($m->load(Yii::$app->request->post('a', $all))) { $m->gone(); }",
      `if (!$m->load(${POST})) { $m->gone(); }`,
      `if ($m->load(${POST})) { } else { $m->gone(); }`,
      "if (!Yii::$app->request->isPost) { $x = 1; } $m->gone();",
      "if (!Yii::$app->request->isPost) { if ($x) { return 1; } } $m->gone();",
      "if (!Yii::$app->request->isPost && $x) { return 1; } $m->gone();",
      "if ($x) { if (!Yii::$app->request->isPost) { return 1; } } $m->gone();",
      "if (Yii::$app->request->isAjax) { $m->gone(); }",
      `$post = ${POST}; $post = $_GET; if ($m->load($post)) { $m->gone(); }`,
      `$post = ${POST}; $post['a'] = 1; if ($m->load($post)) { $m->gone(); }`,
      `$x = $m->load(${POST}) && $m->look(); $m->gone();`,
      `return $m->load(${POST}) && $m->look() || $m->gone();`,
      `if (!$m->load(${POST}) && $m->gone()) { }`,
      "if (Yii::$app->request->isPost === $x) { $m->gone(); }",
    ]) expect(kept(body), body).toBe(true);
    // A `load()` of the app's own can say anything.
    expect(kept(`if ($m->load(${POST})) { $m->gone(); }`, false)).toBe(true);
  });
  it("goes by the app's own load() only where that class is named", async () => {
    const odd = { "models/Odd.php": php("app\\models", "class Odd extends \\yii\\base\\Model { public function load($d, $f = null) { return true; } }") };
    const form = `$m = new \\app\\models\\NAME(); if ($m->load(${POST})) { Order::deleteAll(); }`;
    expect(await look(form.replace("NAME", "Odd"), odd)).toBe(`Order::deleteAll${HERE}`);
    expect(await look(form.replace("NAME", "Order"), odd)).toBeNull();
  });
  it("and in a file that names such a class, by the class that the form is made of", async () => {
    const odd = { "models/Odd.php": php("app\\models", "class Odd extends \\yii\\base\\Model { public function load($d, $f = null) { return true; } }"), "models/Child.php": php("app\\models", "class Child extends Odd {}") };
    // Another action of the same controller uses the class with its own load().
    const around = "public function actionOther() { $o = new \\app\\models\\Odd(); return $o->load([]); }";
    const form = (made: string) => `${made} if ($m->load(${POST})) { Order::deleteAll(); }`;
    expect(await look(form("$m = new Order();"), odd, around)).toBeNull();
    expect(await look(form("$m = new \\app\\models\\Odd();"), odd, around)).toBe(`Order::deleteAll${HERE}`);
    // What comes from such a class has its load().
    expect(await look(form("$m = new \\app\\models\\Child();"), odd, around)).toBe(`Order::deleteAll${HERE}`);
    // Made in two ways, or in a way that does not say its class: not known, and so it counts.
    expect(await look(form("$m = new Order(); $m = new \\app\\models\\Odd();"), odd, around)).toBe(`Order::deleteAll${HERE}`);
    expect(await look(form("$m = $this->find();"), odd, around)).toBe(`Order::deleteAll${HERE}`);
    expect(await look(`if ($this->m->load(${POST})) { Order::deleteAll(); }`, odd, around)).toBe(`Order::deleteAll${HERE}`);
  });
  it("lets the caller's own session be set and cleared, and nothing else by that name", async () => {
    expect(await look("Yii::$app->session->purge(); Yii::$app->session->set('a', 1); Yii::$app->session->destroy();")).toBeNull();
    expect(await look("Yii::$app->session->purge(); Order::deleteAll();")).toBe(`Order::deleteAll${HERE}`);
    expect(await look("$this->store->purge();")).not.toBeNull();
  });
  it("knows a method of the app's own that refuses a GET", async () => {
    const must = (body: string) => `private function must() { ${body} }`;
    const throws = "if (!Yii::$app->request->isPost) { throw new X(); }";
    expect(await look("$this->must(); Order::deleteAll();", {}, must(throws))).toBeNull();
    expect(await look("Order::deleteAll(); $this->must();", {}, must(throws))).not.toBeNull();
    for (const body of ["if (!Yii::$app->request->isPost) { return false; }", `if ($x) { ${throws} }`]) expect(await look("$this->must(); Order::deleteAll();", {}, must(body)), body).not.toBeNull();
  });
});

describe("a page that a parameter names, elsewhere in Qaphela", () => {
  it("is a page of its own, and a finding keeps the identity it had", () => {
    expect(pageTemplate("http://a/index.php?r=order/view&id=7")).toBe("/index.php?r=order/view");
    for (const url of ["http://a/index.php?r=/order/view", "http://a/index.php?r=7", "http://a/index.php?r=http://b/c", "http://a/index.php?x=order/view"]) expect(pageTemplate(url), url).toBe("/index.php");
    expect(routeTemplate("http://a/index.php?r=order/view")).toBe("/index.php");
    expect(routeOf("http://a/index.php?r=order/view&id=7", [{ where: "query", at: "id", value: "7", kind: "integer" }])).toBe("/index.php?r=order/view&id={id}");
  });
  it("belongs to the route that names it, and to no other", () => {
    const template = "/index.php?r=order/view&id={id}";
    for (const address of ["/index.php?r=order/view&id=7", "/index.php?id=7&r=order%2Fview", "/index.php?r=order/view"]) expect(matchesTemplate(template, address), address).toBe(true);
    for (const address of ["/index.php", "/index.php?r=order/list", "/?r=order/view"]) expect(matchesTemplate(template, address), address).toBe(false);
    expect(matchesTemplate("/orders/{id}", "/orders/7?r=x")).toBe(true);
  });
});
