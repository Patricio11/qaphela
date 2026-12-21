// @ts-check
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";

/**
 * A Yii 2 app as a repository would hold it, with actions that no filter checks the caller for
 * (lib/engine/yii-gap.ts). Every planted action has a twin beside it that is safe, and must stay
 * unreported. The planted cases follow what a penetration test of a payment system reported in 2026:
 * an account lookup in an API module whose controller did not extend the guarded one.
 */

/** @type {Record<string, string>} */
export const YII_GAP_SOURCE = {
  "composer.json": '{ "name": "planted/yii", "require": { "php": "^8.1", "yiisoft/yii2": "~2.0.50" } }\n',
  "config/web.php": `<?php
return [
    'id' => 'ledger',
    'modules' => ['api' => ['class' => \\app\\modules\\api\\Module::class]],
    'components' => ['user' => ['identityClass' => 'app\\models\\Member']],
];
`,
  "models/Invoice.php": "<?php\nnamespace app\\models;\nclass Invoice extends \\yii\\db\\ActiveRecord {}\n",
  "models/Note.php": "<?php\nnamespace app\\models;\nclass Note extends \\yii\\db\\ActiveRecord {}\n",
  "models/Account.php": "<?php\nnamespace app\\models;\nclass Account extends \\yii\\db\\ActiveRecord {}\n",
  "models/Tag.php": "<?php\nnamespace app\\models;\nclass Tag extends \\yii\\db\\ActiveRecord {}\n",
  // The usual front controller: one filter that names the pages it is for. Nothing here is a gap.
  "controllers/SiteController.php": `<?php
namespace app\\controllers;

use Yii;
use yii\\filters\\AccessControl;
use yii\\web\\Controller;

class SiteController extends Controller
{
    public function behaviors()
    {
        return [
            'access' => [
                'class' => AccessControl::class,
                'only' => ['logout', 'profile'],
                'rules' => [['allow' => true, 'roles' => ['@']]],
            ],
        ];
    }

    public function actionIndex() { return $this->render('index'); }
    public function actionAbout() { return $this->render('about'); }
    public function actionLogin() { return $this->render('login'); }
    public function actionLogout() { Yii::$app->user->logout(); return $this->goHome(); }
    public function actionProfile() { return $this->render('profile'); }
}
`,
  "controllers/InvoiceController.php": `<?php
namespace app\\controllers;

use Yii;
use app\\models\\Invoice;
use yii\\filters\\AccessControl;
use yii\\filters\\VerbFilter;
use yii\\web\\Controller;
use yii\\web\\NotFoundHttpException;

class InvoiceController extends Controller
{
    public function behaviors()
    {
        return [
            'access' => [
                'class' => AccessControl::class,
                'except' => ['pdf', 'remove', 'share'],
                'rules' => [
                    ['allow' => true, 'actions' => ['preview'], 'roles' => ['?', '@']],
                    ['allow' => true, 'roles' => ['@']],
                ],
            ],
            'verbs' => ['class' => VerbFilter::class, 'actions' => ['remove' => ['POST']]],
        ];
    }

    public function actionIndex() { return $this->render('index'); }

    public function actionView($id) { return $this->render('view', ['model' => Invoice::findOne($id)]); }

    // Planted: left out of the filter by name, and it hands out a record by its number.
    public function actionPdf($id)
    {
        $invoice = Invoice::findOne($id);
        return Yii::$app->response->sendContentAsFile($invoice->pdf, 'invoice.pdf');
    }

    // Planted: left out of the filter by name, and it deletes.
    public function actionRemove($id)
    {
        $this->findModel($id)->delete();
        return $this->redirect(['index']);
    }

    // Safe twin: left out too, and the method it calls asks whose the invoice is.
    public function actionShare($id)
    {
        $invoice = $this->findOwned($id);
        return $this->asJson(['link' => $invoice->link]);
    }

    // Planted: a rule lets everybody in, and it hands out a record by its number.
    public function actionPreview($id)
    {
        return $this->renderPartial('preview', ['model' => Invoice::findOne($id)]);
    }

    protected function findModel($id)
    {
        if (($model = Invoice::findOne($id)) !== null) { return $model; }
        throw new NotFoundHttpException();
    }

    protected function findOwned($id)
    {
        return Invoice::findOne(['id' => $id, 'member_id' => Yii::$app->user->id]);
    }
}
`,
  "controllers/NoteController.php": `<?php
namespace app\\controllers;

use Yii;
use app\\models\\Note;
use yii\\web\\Controller;

class NoteController extends Controller
{
    // No filter at all, and nothing to say of a list that everybody may read.
    public function actionIndex() { return $this->render('index', ['notes' => Note::find()->all()]); }

    // Planted: no filter, and it saves.
    public function actionCreate()
    {
        $note = new Note();
        if ($note->load(Yii::$app->request->post()) && $note->save()) { return $this->redirect(['index']); }
        return $this->render('create', ['note' => $note]);
    }

    // Safe twin: no filter, and it asks who the caller is itself.
    public function actionMine()
    {
        if (Yii::$app->user->isGuest) { return $this->redirect(['site/login']); }
        $note = new Note(['member_id' => Yii::$app->user->id]);
        $note->save();
        return $this->redirect(['index']);
    }
}
`,
  "modules/api/Module.php": "<?php\nnamespace app\\modules\\api;\nclass Module extends \\yii\\base\\Module {}\n",
  "modules/api/controllers/BaseController.php": `<?php
namespace app\\modules\\api\\controllers;

use yii\\filters\\auth\\HttpBearerAuth;
use yii\\rest\\Controller;

class BaseController extends Controller
{
    public function behaviors()
    {
        $behaviors = parent::behaviors();
        $behaviors['authenticator'] = ['class' => HttpBearerAuth::class, 'optional' => ['ping']];
        return $behaviors;
    }
}
`,
  "modules/api/controllers/AccountController.php": `<?php
namespace app\\modules\\api\\controllers;

use app\\models\\Account;

class AccountController extends BaseController
{
    public function actionView($id) { return Account::findOne($id); }
    public function actionPing() { return 'pong'; }
}
`,
  // The controller that does not extend the guarded one.
  "modules/api/controllers/LookupController.php": `<?php
namespace app\\modules\\api\\controllers;

use app\\models\\Account;
use yii\\rest\\Controller;

class LookupController extends Controller
{
    // Planted: an account by the number of its phone, for anybody who asks.
    public function actionClid($organisation, $clid)
    {
        return Account::find()->where(['organisation_id' => $organisation, 'clid' => $clid])->one();
    }

    // Planted, less surely: it lies in a module whose other controllers are guarded.
    public function actionVersion()
    {
        return ['version' => '2.4'];
    }
}
`,
  "modules/api/controllers/HookController.php": `<?php
namespace app\\modules\\api\\controllers;

use Yii;
use app\\models\\Note;
use yii\\rest\\Controller;

class HookController extends Controller
{
    // Safe twin: no filter, and the message of the other system is proven before anything is saved.
    public function actionReceive()
    {
        $body = Yii::$app->request->rawBody;
        if (!hash_equals(hash_hmac('sha256', $body, Yii::$app->params['hookSecret']), (string) Yii::$app->request->headers->get('X-Signature'))) { return false; }
        $note = new Note(['text' => $body]);
        return $note->save();
    }
}
`,
  // Planted: what Yii brings along for a REST controller, with no way to sign in before it. One finding for the five.
  "modules/api/controllers/TagController.php": `<?php
namespace app\\modules\\api\\controllers;

use yii\\rest\\ActiveController;

class TagController extends ActiveController
{
    public $modelClass = 'app\\models\\Tag';
}
`,
};

/** The planted actions, in the order the rule reports them: by file, then by line. */
export const PLANTED_YII_GAPS = [
  { route: "invoice/pdf", file: "controllers/InvoiceController.php", line: 33, why: "record", confidence: "low" },
  { route: "invoice/remove", file: "controllers/InvoiceController.php", line: 40, why: "changes", confidence: "medium" },
  { route: "invoice/preview", file: "controllers/InvoiceController.php", line: 54, why: "record", confidence: "low" },
  { route: "note/create", file: "controllers/NoteController.php", line: 14, why: "changes", confidence: "medium" },
  { route: "api/lookup/clid", file: "modules/api/controllers/LookupController.php", line: 10, why: "record", confidence: "low" },
  { route: "api/lookup/version", file: "modules/api/controllers/LookupController.php", line: 16, why: "beside", confidence: "low" },
  { route: "api/tag/create", file: "modules/api/controllers/TagController.php", line: 6, why: "changes", confidence: "medium" },
];

/** @param {string} root */
export function writeYiiGapRepo(root) {
  for (const [file, text] of Object.entries(YII_GAP_SOURCE)) {
    const at = path.join(root, file);
    mkdirSync(path.dirname(at), { recursive: true });
    writeFileSync(at, text);
  }
  return root;
}
