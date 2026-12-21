import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { GuardedRoute } from "@/lib/engine/laravel-gap";
import { DEBUG_RULE, laravelOpen, LOOSE_RULE, NOTIFY_RULE, openDrafts, openFindings, type OpenHandler, yiiOpen } from "@/lib/engine/notify-gap";
import { refusesGuests, type YiiGuarded, yiiGapDrafts, yiiGaps } from "@/lib/engine/yii-gap";
import { readSource } from "@/lib/scan/source-routes";

/**
 * What a handler that nothing stands before must do itself (lib/engine/notify-gap.ts): prove a message of
 * another system, compare its signature in constant time, and print nothing of the server. The rules are
 * pure, so the first part hands them handlers. The second reads a small payment app the way a scan does.
 * No name in it is of a real provider.
 */

const open = (name: string, code: string, over: Partial<OpenHandler> = {}): OpenHandler => ({ framework: "Yii 2", name, template: `/${name}`, methods: ["POST"], file: `controllers/${name.split("/")[0]}.php`, line: 12, snippet: "    public function actionIpn()", answers: `app\\controllers\\X::${name}`, code, beyond: "", said: code, checks: false, writes: /->\s*save\s*\(/.test(code), own: true, ...over });
const rules = (handlers: OpenHandler[]) => openFindings(handlers).map((one) => `${one.rule.split(":")[1]} ${one.handler.name}`);
const PAID = "{ $order = Order::findOne($post['id']); $order->status = 1; $order->save(); }";

describe("a message of another system that is believed without a proof", () => {
  it("is reported where the handler is named for such a message, writes, and proves nothing", () => {
    for (const name of ["bank/ipn", "shop/webhook", "api/webhooks/bank", "wallet/callback", "bank/notify"]) expect(rules([open(name, PAID)]), name).toEqual([`notification-without-proof ${name}`]);
    const [draft] = openDrafts(openFindings([open("bank/ipn", PAID)]));
    expect(draft).toMatchObject({ tool: "routes", ruleId: NOTIFY_RULE, category: "auth", cwe: "CWE-345", severity: "high", confidence: "low", location: { kind: "file", value: "controllers/bank.php", line: 12 }, title: "A message of another system is believed without a proof of who sent it: bank/ipn" });
    expect(draft?.description).toContain("answers bank/ipn at /bank/ipn, for POST");
    expect(draft?.verification).toBeUndefined();
  });

  it("is not reported where the write is in a class that it calls and a proof stands there, or the other way round", () => {
    // The controller hands the message on, and the class of the provider writes: reported.
    expect(rules([open("bank/ipn", "{ Bank::handleIpn($raw); }", { beyond: PAID, writes: true })])).toEqual(["notification-without-proof bank/ipn"]);
    // The class of the provider proves it.
    expect(rules([open("bank/ipn", "{ Bank::handleIpn($raw); }", { beyond: `{ if (!hash_equals(hash_hmac('sha256', $raw, $key), $given)) { return; } } ${PAID}`, writes: true })])).toEqual([]);
  });

  it("is silent wherever something may be a proof of the sender, also a weak one", () => {
    const proofs = [
      "if (!hash_equals($expected, $given)) { return; }",
      "$ok = openssl_verify($raw, $sig, $pem);",
      "$event = Webhook::constructEvent($raw, $header, $secret);",
      "if ($this->getSignature($post) != $given) { return; }",
      "if ($signature == $expected) { }",
      "if ($apiKey !== $configured) { throw new Exception(); }",
      "if (!in_array($request->userIP, $whitelist)) { return; }",
      "if (!in_array(Util::getOriginIp(), $allowed_ips)) { return; }",
      "$state = $client->checkTransactionStatus($reference);",
      "$paid = $gateway->verifyPayment($id);",
      "$plain = openssl_decrypt($body, $cipher, $key, 0, $iv, $tag);",
      "[$user, $password] = $request->getAuthCredentials();",
      "$claims = JWT::decode($token, $keys);",
    ];
    for (const proof of proofs) expect(rules([open("bank/ipn", `{ ${proof} ${PAID} }`)]).filter((one) => one.startsWith("notification")), proof).toEqual([]);
    // A proof that is known only by the name of a field or of a header, which stands in a text.
    for (const said of ["$given = $post['signature'];", "$key = $headers->get('X-Api-Key');", "$auth = $_SERVER['HTTP_AUTHORIZATION'];"]) expect(rules([open("bank/ipn", PAID, { said: `${said} ${PAID}` })]), said).toEqual([]);
  });

  it("is not reported for a handler that writes nothing, asks who the caller is, or is named for something else", () => {
    expect(rules([open("bank/ipn", "{ return 'OK'; }")])).toEqual([]);
    expect(rules([open("bank/ipn", PAID, { checks: true })])).toEqual([]);
    // Such an action is read by the comparison of filters, which reports it when it writes.
    expect(rules([open("order/remove", PAID), open("bank/topup-ipn", PAID), open("bank/return", PAID)])).toEqual([]);
  });

  it("is one finding for a method that several controllers inherit, named by the controller that writes it", () => {
    const base = open("payments/ipn", PAID, { file: "controllers/PaymentsController.php" });
    const got = openFindings([{ ...base, name: "cards/ipn", own: false }, { ...base, name: "wallets/ipn", own: false }, base]);
    expect(got.map((one) => one.handler.name)).toEqual(["payments/ipn"]);
  });
});

describe("a signature that is compared with an operator", () => {
  it("is reported where no comparison in constant time stands in the code", () => {
    for (const code of ["if ($signature != $expected) { return; }", "if ($expected == $post->signature) { }", "if (Eps::getSignature($data) == $given) { $m->save(); }", "if (strcasecmp($expected, $hashcheck) !== 0) { return; }", "return $this->buildHmac($raw) === $header;"]) expect(rules([open("payout/decision", `{ ${code} }`)]), code).toEqual(["proof-compared-loosely payout/decision"]);
    // The field of the message stands in a text.
    expect(rules([open("payout/decision", "{ }", { said: "{ if ($expected == $post['signature']) { } }" })])).toEqual(["proof-compared-loosely payout/decision"]);
    expect(openDrafts(openFindings([open("payout/decision", "{ if ($signature != $expected) { return; } }")]))[0]).toMatchObject({ ruleId: LOOSE_RULE, severity: "low", confidence: "medium", cwe: "CWE-208" });
  });

  it("is not reported with hash_equals, for a test that the signature is there at all, or behind a check of the caller", () => {
    expect(rules([open("payout/decision", "{ if (!hash_equals($expected, $signature)) { return; } if ($signature == $other) { } }")])).toEqual([]);
    for (const code of ["if ($signature === null) { return; }", "if ($signature == '') { return; }", "if ($checksum !== false) { }"]) expect(rules([open("payout/decision", `{ ${code} }`)]), code).toEqual([]);
    expect(rules([open("payout/decision", "{ if ($signature != $expected) { return; } }", { checks: true })])).toEqual([]);
  });
});

describe("a page that prints what the server knows of itself", () => {
  it("is reported for the variables of the server, of its environment and for phpinfo", () => {
    for (const code of ["{ var_dump($_SERVER); }", "{ echo '<pre>'; print_r($_ENV); }", "{ phpinfo(); }", "{ var_dump($_POST, $_REQUEST); var_export($_SERVER); }"]) expect(rules([open("site/info", code)]), code).toEqual(["debug-output-open site/info"]);
    expect(openDrafts(openFindings([open("site/info", "{ phpinfo(); }")]))[0]).toMatchObject({ ruleId: DEBUG_RULE, severity: "medium", category: "info_leak", cwe: "CWE-215" });
  });

  it("is not reported for what a page prints of its own values, or for code that a class beyond it holds", () => {
    expect(rules([open("site/info", "{ var_dump($model); print_r($rows); }")])).toEqual([]);
    expect(rules([open("site/info", "{ return Tool::show(); }", { beyond: "{ var_dump($_SERVER); }" })])).toEqual([]);
  });
});

describe("the handlers that the rules are given", () => {
  it("are the actions of Yii and the routes of Laravel that no check of the caller stands before", () => {
    const handler = (code: string): NonNullable<YiiGuarded["handler"]> => ({ name: "app\\controllers\\BankController::actionIpn", file: "controllers/BankController.php", line: 9, snippet: "", code, beyond: "{ $order->save(); }", said: code });
    const action = (route: string, over: Partial<YiiGuarded>): YiiGuarded => ({ route, template: `/${route}`, methods: ["POST"], file: "controllers/BankController.php", group: "", filters: [], left: [], guests: false, needs: [], builtin: null, handler: handler("{ Bank::handleIpn($raw); }"), ...over });
    const got = yiiOpen([action("bank/ipn", {}), action("bank/list", { filters: ["AccessControl"] }), action("bank/gone", { handler: null }), action("bank/mine", { handler: handler("{ if (Yii::$app->user->isGuest) { return; } }") })]);
    expect(got.map((one) => [one.name, one.writes, one.checks, one.own])).toEqual([["bank/ipn", true, false, true], ["bank/mine", true, true, true]]);

    const route = (template: string, middleware: string[], code: string): GuardedRoute => ({ template, methods: ["POST"], file: "routes/api.php", middleware, handler: { name: "App\\Http\\Controllers\\HookController@bank", file: "app/Http/Controllers/HookController.php", line: 14, snippet: "", code, requests: [] } });
    const laravel = laravelOpen([route("/webhooks/bank", ["api"], "{ Order::where('id', $request->id)->update(['paid' => true]); }"), route("/webhooks/card", ["api"], "{ $event = Webhook::constructEvent($a, $b, $c); $order->save(); }"), route("/orders", ["api", "auth:sanctum"], "{ $order->save(); }")]);
    expect(laravel.map((one) => one.name)).toEqual(["/webhooks/bank", "/webhooks/card"]);
    expect(rules(laravel)).toEqual(["notification-without-proof /webhooks/bank"]);
  });
});

describe("code that runs before every action", () => {
  it("is a check of the caller only where it sends away somebody who is not signed in", () => {
    for (const code of ["if (Yii::$app->user->isGuest) { return $this->redirect(['site/login']); }", "if (\\Yii::$app->user->getIsGuest()) { throw new ForbiddenHttpException(); }", "if (!Yii::$app->user->can('manage')) { throw new ForbiddenHttpException(); }", "if (Yii::$app->user->identity === null) { return false; }", "Yii::$app->user->loginRequired();", "if (!$this->checkAccess($action)) { throw new ForbiddenHttpException(); }"]) expect(refusesGuests(code), code).toBe(true);
    // It names the user and throws, and a visitor walks through: a ban by address, a limit for one role, a greeting.
    for (const code of ["if (Range::isBanned(Yii::$app->request->userIP)) { throw new UnauthorizedHttpException(); } if (!Yii::$app->user->isGuest) { $this->greet(); }", "if (Yii::$app->user->can('readOnly')) { if (in_array($action->id, $writes)) { throw new ForbiddenHttpException(); } }", "$this->layout = Yii::$app->user->isGuest ? 'open' : 'main';", ""]) expect(refusesGuests(code), code).toBe(false);
  });
});

/** A small payment app: a base controller with an open list, two providers that inherit it, and their classes. */
const APP: Record<string, string> = {
  "composer.json": '{ "name": "planted/pay", "require": { "php": "^8.1", "yiisoft/yii2": "~2.0.50" } }\n',
  "config/web.php": "<?php\nreturn ['id' => 'pay', 'components' => ['user' => ['identityClass' => 'app\\\\models\\\\Member']]];\n",
  "models/Payment.php": "<?php\nnamespace app\\models;\nclass Payment extends \\yii\\db\\ActiveRecord {}\n",
  "controllers/BaseController.php": `<?php
namespace app\\controllers;

use Yii;
use yii\\web\\Controller;
use yii\\web\\ForbiddenHttpException;

class BaseController extends Controller
{
    public function beforeAction($action)
    {
        // A limit for one role. A visitor walks through.
        if (Yii::$app->user->can('readOnly') && $action->id === 'refund') {
            throw new ForbiddenHttpException();
        }
        return parent::beforeAction($action);
    }
}
`,
  "controllers/PaymentsController.php": `<?php
namespace app\\controllers;

use Yii;
use app\\models\\Payment;
use yii\\filters\\AccessControl;

class PaymentsController extends BaseController
{
    public function behaviors()
    {
        return [
            'access' => [
                'class' => AccessControl::class,
                'rules' => [
                    ['actions' => ['ipn', 'receipt', 'trace'], 'allow' => true],
                    ['allow' => true, 'roles' => ['@']],
                ],
            ],
        ];
    }

    public function actionIndex() { return $this->render('index'); }
    public function actionRefund($id) { $payment = Payment::findOne($id); $payment->refunded = 1; $payment->save(); }
    public function actionIpn() { return 'OK'; }
    public function actionReceipt($id)
    {
        return $this->render('receipt', ['payment' => Payment::findOne($id)]);
    }
    public function actionTrace()
    {
        var_dump($_POST, $_SERVER);
    }
}
`,
  "controllers/NorthbankController.php": `<?php
namespace app\\controllers;

use app\\services\\Northbank;

class NorthbankController extends PaymentsController
{
    public function actionIpn()
    {
        $raw = file_get_contents('php://input');
        Northbank::handleIpn($raw);
        return '';
    }
}
`,
  "controllers/SouthpayController.php": `<?php
namespace app\\controllers;

use app\\services\\Southpay;

class SouthpayController extends PaymentsController
{
    public function actionIpn()
    {
        Southpay::handleIpn(file_get_contents('php://input'));
        return '';
    }
}
`,
  "controllers/EastpayController.php": `<?php
namespace app\\controllers;

use app\\services\\Eastpay;

class EastpayController extends PaymentsController
{
    public function actionIpn()
    {
        Eastpay::handleIpn(\\Yii::$app->request->post());
        return '';
    }
}
`,
  // It writes what the message says. A function that would prove the message is there, and nothing calls it.
  "services/Northbank.php": `<?php
namespace app\\services;

use app\\models\\Payment;

class Northbank
{
    public static function handleIpn($raw)
    {
        $post = json_decode($raw, true);
        $payment = Payment::findOne($post['id']);
        self::mark($payment, $post['status']);
    }

    private static function mark($payment, $status)
    {
        $payment->paid = $status === 'COMPLETE' ? 1 : 0;
        $payment->save();
    }

    public static function proves($raw, $given, $key)
    {
        return hash_equals(hash_hmac('sha256', $raw, $key), $given);
    }
}
`,
  // The same, with the proof on the way to the write.
  "services/Southpay.php": `<?php
namespace app\\services;

use app\\models\\Payment;

class Southpay
{
    public static function handleIpn($raw)
    {
        if (!self::proves($raw)) {
            return;
        }
        $post = json_decode($raw, true);
        $payment = Payment::findOne($post['id']);
        $payment->paid = 1;
        $payment->save();
    }

    private static function proves($raw)
    {
        return hash_equals(hash_hmac('sha256', $raw, getenv('SOUTHPAY_KEY')), $_SERVER['HTTP_X_SIGNATURE'] ?? '');
    }
}
`,
  // A proof, compared with an operator.
  "services/Eastpay.php": `<?php
namespace app\\services;

use app\\models\\Payment;

class Eastpay
{
    public static function handleIpn($post)
    {
        $expected = md5(getenv('EASTPAY_KEY') . $post['id'] . $post['amount']);
        if ($expected != $post['signature']) {
            return;
        }
        $payment = Payment::findOne($post['id']);
        $payment->paid = 1;
        $payment->save();
    }
}
`,
};

describe("a small payment app, read the way a scan reads it", () => {
  let root = "";
  let actions: YiiGuarded[] = [];
  beforeAll(async () => {
    root = mkdtempSync(path.join(tmpdir(), "qaphela-notify-"));
    for (const [name, text] of Object.entries(APP)) {
      mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
      writeFileSync(path.join(root, name), text);
    }
    actions = (await readSource(root)).yiiGuarded ?? [];
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it("the handler that writes without a proof is reported, also with a proof in its class that nothing calls", () => {
    const found = openFindings(yiiOpen(actions));
    expect(found.map((one) => `${one.rule.split(":")[1]} ${one.handler.name} ${one.handler.file}:${one.handler.line}`)).toEqual([
      "proof-compared-loosely eastpay/ipn controllers/EastpayController.php:8",
      "notification-without-proof northbank/ipn controllers/NorthbankController.php:8",
      "debug-output-open payments/trace controllers/PaymentsController.php:30",
    ]);
  });

  it("a limit for one role before every action is no check, so the open list of the base controller is read", () => {
    const by = new Map(actions.map((one) => [one.route, one]));
    expect(by.get("payments/index")?.filters).toEqual(["AccessControl"]);
    expect(by.get("northbank/receipt")).toMatchObject({ filters: [], left: ["AccessControl has a rule that lets everybody in"] });
    // An inherited action is one finding, named by the controller that writes it, with the others beside it.
    const gaps = yiiGaps(actions).gaps;
    expect(gaps.map((gap) => [gap.action.route, gap.why, gap.also])).toEqual([["payments/receipt", "record", ["eastpay/receipt", "northbank/receipt", "southpay/receipt"]]]);
    expect(yiiGapDrafts(gaps)[0]?.description).toContain("Other controllers inherit this action, and no filter stands before it there either: eastpay/receipt, northbank/receipt, southpay/receipt.");
  });
});
