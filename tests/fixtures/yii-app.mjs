// @ts-check
import http from "node:http";

/**
 * An app as a Yii 2 repository would hold it, and a server that answers as that app would: a parameter
 * names the page, and most pages have one path. The front page links to every address, and none of the
 * names says what the address does. Only the source does.
 *
 * `server.opened` is the app's own count of every page that was asked for.
 */

/** @type {Record<string, string>} */
export const YII_SOURCE = {
  "composer.json": '{ "require": { "yiisoft/yii2": "~2.0.50" } }',
  "config/web.php":
    "<?php\nreturn [\n  'id' => 'slipway',\n  'modules' => ['club' => ['class' => \\app\\modules\\club\\Module::class], 'gii' => ['class' => 'yii\\gii\\Module']],\n  'components' => ['harbour' => ['class' => 'app\\components\\Harbour'], 'user' => ['identityClass' => 'app\\models\\Member']],\n];",
  "controllers/SiteController.php":
    "<?php\nnamespace app\\controllers;\nuse Yii;\nuse yii\\web\\Controller;\nclass SiteController extends Controller {\n  public function actionIndex() { return $this->render('index'); }\n}",
  "controllers/BerthController.php":
    "<?php\nnamespace app\\controllers;\nuse Yii;\nuse app\\models\\{Berth, VisitLog};\nuse yii\\filters\\VerbFilter;\nuse yii\\web\\Controller;\nclass BerthController extends Controller {\n  public function behaviors() { return ['verbs' => ['class' => VerbFilter::class, 'actions' => ['clear' => ['POST']]]]; }\n  public function actionMap() { return $this->asJson(Berth::find()->all()); }\n  public function actionShow($id) { Yii::$app->harbour->hold(Berth::findOne($id)); return 'ok'; }\n  public function actionForm() {\n    $model = new Berth();\n    if ($model->load(Yii::$app->request->post()) && $model->save()) { return $this->redirect(['map']); }\n    return $this->render('form', ['model' => $model]);\n  }\n  public function actionTides() { Yii::$app->db->createCommand()->insert('visit_log', ['page' => 'tides'])->execute(); return 'ok'; }\n  public function actionRota() { return Yii::$app->harbour->tidy(); }\n  public function actionClear() { Berth::deleteAll(); }\n}",
  "components/Harbour.php":
    "<?php\nnamespace app\\components;\nuse app\\models\\Berth;\nclass Harbour extends \\yii\\base\\Component {\n  public function hold(Berth $berth) { $berth->updateAttributes(['held' => 1]); }\n  public function tidy() { return Berth::deleteAll(['old' => 1]); }\n}",
  "models/Berth.php": "<?php\nnamespace app\\models;\nclass Berth extends \\yii\\db\\ActiveRecord {}",
  "modules/club/Module.php":
    "<?php\nnamespace app\\modules\\club;\nclass Module extends \\yii\\base\\Module {\n  public function beforeAction($action) { \\app\\models\\Berth::updateAllCounters(['members' => 1]); return parent::beforeAction($action); }\n}",
  "modules/club/controllers/DefaultController.php":
    "<?php\nnamespace app\\modules\\club\\controllers;\nclass DefaultController extends \\yii\\web\\Controller {\n  public function actionIndex() { return 'club'; }\n  public function actionNews() { return 'news'; }\n}",
  "views/site/index.php": "<h1>Slipway</h1>",
  "views/berth/form.php": "<?php $form = \\yii\\widgets\\ActiveForm::begin(); ?>",
  "views/layouts/main.php": "<?= $content ?>",
};

/** In the source these change something, and nothing in their names or links says so. */
export const YII_CHANGES = ["berth/show", "berth/rota", "club", "club/default/news"];
export const YII_READS = ["berth/map", "berth/form", "berth/tides"];
/** Other ways to write the same pages, which the front page has too. @param {string} page */
const links = (page) => [`/index.php?r=${page}&id=7`, ...(YII_CHANGES.includes(page) ? [`/?id=7&r=${page.replaceAll("/", "%2F")}`, `/index.php/${page}`] : [])];

/** The page that Yii would open. @param {string} url */
function pageOf(url) {
  const [path = "", query = ""] = url.split("#")[0]?.split("?") ?? [];
  const named = new URLSearchParams(query).getAll("r").at(-1);
  let inPath = "";
  try {
    inPath = decodeURIComponent(path).replace(/\/{2,}/g, "/").replace(/^\/index\.php(?=\/|$)/, "");
  } catch {
    inPath = path;
  }
  return (named || inPath).replace(/^\/+|\/+$/g, "");
}

export function createYiiApp() {
  /** @type {string[]} */
  const opened = [];
  const server = http.createServer((req, res) => {
    const page = pageOf(req.url ?? "/");
    if (req.method === "GET") opened.push(page);
    const known = page === "" || page === "site/index" || [...YII_CHANGES, ...YII_READS].includes(page);
    res.writeHead(known ? 200 : 404, { "content-type": "text/html" });
    res.end(page === "" ? `<!doctype html><title>Slipway</title>${[...YII_CHANGES, ...YII_READS].flatMap(links).map((one) => `<a href="${one.replaceAll("&", "&amp;")}">Look</a>`).join("\n")}` : known ? `<!doctype html><title>Slipway</title><p>${page}</p>` : "Not found");
  });
  return Object.assign(server, { opened });
}
