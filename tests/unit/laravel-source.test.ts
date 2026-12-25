import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { maskBlade, maskPhp, readPhp } from "@/lib/engine/php-source";
import { mayAllow, placeChanges } from "@/lib/engine/source-changes";
import { summariseSource } from "@/lib/scan/run-scan";
import { readSource } from "@/lib/scan/source-routes";
import { sayWay, sourceSentences } from "@/lib/scan/source-sentences";
import { sourceReason } from "@/scanner-images/egress-proxy/guard";
import { createEgressProxy, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";

/** The routes of a Laravel app and what they change on a GET. Every case is a small repository on disk. */

const root = mkdtempSync(path.join(tmpdir(), "qaphela-laravel-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
let n = 0;
function repo(files: Record<string, string>): string {
  const folder = path.join(root, String(n++));
  for (const [file, text] of Object.entries({ "composer.json": '{"require":{"laravel/framework":"^12.0"},"autoload":{"psr-4":{"App\\\\":"app/"}}}', ...files })) {
    mkdirSync(path.dirname(path.join(folder, file)), { recursive: true });
    writeFileSync(path.join(folder, file), text);
  }
  return folder;
}
const USES = "use Illuminate\\Support\\Facades\\{Route, DB, Auth, Cache, Mail, Http, Storage, Artisan};\nuse App\\Http\\Controllers\\OrderController;\nuse App\\Models\\{Order, AuditLog};\n";
const read = (files: Record<string, string>, ...more: [allowances?: Parameters<typeof readSource>[1], path?: string]) => readSource(repo(files), ...more);
const web = (routes: string, more: Record<string, string> = {}) => read({ "routes/web.php": `<?php\n${USES}${routes}`, ...more });
const list = (reading: Awaited<ReturnType<typeof readSource>>) => reading.routes.map((one) => `${one.methods.join("|")} ${one.template}${one.rest ? ` (${one.rest})` : ""}`);
/** An app that says where its routes are. Without it, the reader is not sure of any of them. */
const BOOT = { "bootstrap/app.php": "<?php\nreturn Application::configure()->withRouting(web: __DIR__.'/../routes/web.php')->create();" };
/** What is found for one closure behind `/x`. */
const closure = async (body: string, more: Record<string, string> = {}, params = "") => (await web(`Route::get('/x', function (${params}) {\n${body}\n});`, more)).routes[0]?.changes;
const php = (namespace: string, body: string, uses = "") => `<?php\nnamespace ${namespace};\nuse Illuminate\\Support\\Facades\\{DB, Auth, Mail};\nuse App\\Models\\Order;\n${uses}\n${body}\n`;
const controller = (methods: string, uses = "") => ({ "app/Http/Controllers/OrderController.php": php("App\\Http\\Controllers", `class OrderController extends Controller\n{\n${methods}\n}`, uses) });
const show = async (methods: string, more: Record<string, string> = {}, uses = "") => (await web("Route::get('/x', [OrderController::class, 'show']);", { ...controller(methods, uses), ...more })).routes[0]?.changes;
const MODEL = { "app/Models/Order.php": php("App\\Models", "class Order extends \\Illuminate\\Database\\Eloquent\\Model\n{\n  public function markSeen(): void { $this->seen = true; $this->save(); }\n  public function total(): int { return 1; }\n}") };

describe("the installed packages of a Laravel app", () => {
  const needs = (...names: string[]) => ({ "composer.json": JSON.stringify({ require: { "laravel/framework": "^12.0", ...Object.fromEntries(names.map((name) => [name, "*"])) }, autoload: { "psr-4": { "App\\": "app/" } } }) });
  const about = (space: string) => JSON.stringify({ autoload: { "psr-4": { [space]: "src/" } } });
  const kit = (body: string, more: Record<string, string> = {}) => ({ ...needs("shop/kit"), "vendor/shop/kit/composer.json": about("Shop\\Kit\\"), "vendor/shop/kit/src/Counter.php": `<?php\nnamespace Shop\\Kit;\nuse Illuminate\\Support\\Facades\\DB;\nuse Shop\\Kit\\Models\\Hit;\nclass Counter {\n  public function __construct(private $files, private Hit $hit) {}\n  public function look() { return 1; }\n  public function count() { ${body} }\n  public static function hit() { ${body} }\n}`, ...more });
  const uses = "use Shop\\Kit\\Counter;";
  const calls = async (files: Record<string, string>, line = "$counter->count();") => (await show(`public function show(Counter $counter) { ${line} }`, files, uses)) ?? null;
  const said = "DB::update(hits) in the package shop/kit";

  it("are followed by the class that the app names, and no other", async () => {
    const files = kit("DB::table('hits')->update(['n' => 1]);");
    expect(await calls(files)).toBe(said);
    expect(await calls(files, "Counter::hit();")).toBe(said);
    expect(await calls(files, "$counter->look();")).toBeNull();
    expect(await calls(files, "$other->count();")).toBeNull();
    // Not asked for by the app itself.
    expect(await calls({ ...files, ...needs() })).toBeNull();
  });
  it("count by what is surely written, and a name in the app still says what it said", async () => {
    for (const body of ["$this->items->delete('a');", "$thing->save();", "$this->sendReminder();", "unlink('/tmp/a');", "return 1;"]) expect(await calls(kit(body)), body).toBeNull();
    expect(await calls(kit("Hit::create([]);"))).toBe("Hit::create in the package shop/kit");
    expect(await calls(kit("$this->hit->save();"))).toBe("$this->hit->save in the package shop/kit");
    const trait = { "vendor/shop/kit/src/HasRoles.php": "<?php\nnamespace Shop\\Kit;\ntrait HasRoles { public function assignRole($role) { return $this; } }", "app/Models/Order.php": php("App\\Models", "class Order extends \\Illuminate\\Database\\Eloquent\\Model { use \\Shop\\Kit\\HasRoles; }") };
    expect(await show("public function show(Order $order) { $order->assignRole('a'); }", kit("", trait))).toContain("assignRole in app/Http/Controllers/OrderController.php");
  });
  it("are read for a route and a middleware that a package answers, and said on the scan page", async () => {
    const files = kit("DB::table('hits')->update(['n' => 1]);", { "vendor/shop/kit/src/Gate.php": "<?php\nnamespace Shop\\Kit;\nuse Illuminate\\Support\\Facades\\DB;\nclass Gate { public function handle($request, $next) { DB::table('seen')->insert([]); return $next($request); } }" });
    const reading = await web("Route::get('/hits', [\\Shop\\Kit\\Counter::class, 'count']);\nRoute::get('/y', fn () => 1)->middleware(\\Shop\\Kit\\Gate::class);", files);
    expect(reading.routes.map((one) => [one.template, one.changes])).toEqual([["/hits", said], ["/y", "DB::insert(seen) in the package shop/kit"]]);
    expect(reading.laravel?.elsewhere).toBe(0);
    expect(reading.packages).toEqual({ read: ["shop/kit"], unread: [] });
    expect(sourceSentences(summariseSource(reading)).join(" ")).toContain("in 1 installed package was followed");
  });
  it("never lead out of the folder", async () => {
    const files = { ...kit("DB::table('hits')->delete();"), "vendor/shop/kit/composer.json": JSON.stringify({ autoload: { "psr-4": { "Shop\\Kit\\": "../../../other/" } } }), "other/Counter.php": "<?php\nnamespace Shop\\Kit;\nclass Counter { public function count() { DB::table('hits')->delete(); } }" };
    expect(await calls(files)).toBeNull();
  });
});

describe("PHP as text", () => {
  it("knows comments, texts and what is outside PHP", () => {
    const { code, text } = maskPhp("<p>Order::create()</p><?php // Order::create()\n# x()\n/* y() */ $a = 'it\\'s; {'; $b = <<<SQL\n  DELETE FROM a; {\n  SQL;\n#[Attr]\nrun(\"}\"); ?> tail()");
    expect(code).not.toMatch(/create|x\(|y\(|tail|\{|\}/);
    expect(code).toContain("#[Attr]");
    expect(code).toContain("run(");
    expect(text).toContain("DELETE FROM a");
  });
  it("finds classes, methods, traits and the names that are imported", () => {
    const file = readPhp({ path: "a.php", text: "<?php\nnamespace App\\A;\nuse X\\{Y, Z as Q};\nuse Other\\Thing;\nabstract class B extends Q implements Y, Thing {\n  use Helps, \\Root\\Trait2;\n  public function one(int $a): ?string { return new class extends Z { function hidden() {} }; }\n  abstract function two();\n}\nif (true) { function helper() { return 1; } }" });
    expect(file.classes).toMatchObject([{ name: "App\\A\\B", parent: "X\\Z", interfaces: ["X\\Y", "Other\\Thing"], traits: ["App\\A\\Helps", "Root\\Trait2"] }]);
    expect([...(file.classes[0]?.methods.keys() ?? [])]).toEqual(["one", "two"]);
    expect([...file.functions.keys()]).toEqual(["helper"]);
  });
  it("reads only the PHP of a Blade template", () => {
    const { code } = maskBlade('<a onclick="gone()">Order::create()</a> {{-- hidden() --}} {{ $a->shown() }} @if ($b->asked()) @php $c->ran(); @endphp <x-card :item="$d->given()" /> mail@example.com');
    for (const name of ["shown", "asked", "ran", "given"]) expect(code, name).toContain(name);
    for (const name of ["gone", "create", "hidden", "example"]) expect(code, name).not.toContain(name);
  });
});

describe("the route list", () => {
  it("has every way to write a route", async () => {
    const reading = await web(`
      Route::get('/', fn () => 1);
      Route::post('orders', [OrderController::class, 'store']);
      Route::match(['get', 'post'], '/search', 'OrderController@search');
      Route::any('any', [OrderController::class, 'any']);
      Route::view('/about', 'about');
      Route::redirect('/old', '/new');
      // Route::get('/commented', fn () => 1);
      Route::get('/orders/{order:slug}', [OrderController::class, 'show'])->name('x');
      Route::get('/files/{path}', fn () => 1)->where('path', '.*');
      Route::get('/year/{year?}', fn () => 1);
      Route::get('/report-{id}.pdf', fn () => 1);
    `);
    expect(list(reading)).toEqual(["GET /", "GET /about", "GET|POST|PUT|PATCH|DELETE|OPTIONS /any", "GET /files/{path} (some)", "GET /old", "POST /orders", "GET /orders/{order}", "GET /{report_id_pdf}", "GET|POST /search", "GET /year", "GET /year/{year}"].sort((a, b) => (a.split(" ")[1] ?? "").localeCompare(b.split(" ")[1] ?? "")));
  });
  it("follows groups, prefixes and files", async () => {
    const reading = await web(
      `Route::prefix('admin')->middleware('auth')->group(function () {
        Route::get('/', fn () => 1);
        Route::group(['prefix' => 'users'], function () { Route::get('{user}', fn () => 1); });
        Route::controller(OrderController::class)->prefix('orders')->group(function () { Route::get('/', 'index'); });
        require __DIR__.'/more.php';
      });
      Route::prefix('shop')->group(base_path('routes/more.php'));`,
      { "routes/more.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('more', fn () => 1);" },
    );
    expect(list(reading)).toEqual(["GET /admin", "GET /admin/more", "GET /admin/orders", "GET /admin/users/{user}", "GET /shop/more"]);
    expect(reading.laravel?.missed).toEqual([]);
  });
  it("writes out resources", async () => {
    const all = async (text: string) => list(await web(text));
    expect(await all("Route::resource('photos', OrderController::class);")).toEqual(["GET|POST /photos", "GET|PUT|PATCH|DELETE /photos/{photo}", "GET /photos/{photo}/edit", "GET /photos/create"]);
    expect(await all("Route::apiResource('photos.comments', OrderController::class)->only(['index', 'show']);")).toEqual(["GET /photos/{photo}/comments", "GET /photos/{photo}/comments/{comment}"]);
    expect(await all("Route::resources(['a' => OrderController::class, 'categories' => OrderController::class], ['only' => ['show']]);")).toEqual(["GET /a/{a}", "GET /categories/{category}"]);
    expect(await all("Route::resource('photos', OrderController::class)->except('create', 'edit', 'update', 'destroy')->parameters(['photos' => 'pic']);")).toEqual(["GET|POST /photos", "GET /photos/{pic}"]);
    expect(await all("Route::singleton('profile', OrderController::class);")).toEqual(["GET|PUT|PATCH /profile", "GET /profile/edit"]);
  });
  it("starts at bootstrap/app.php, with its prefix for the API", async () => {
    const files = { "routes/web.php": `<?php\n${USES}Route::get('a', fn () => 1);`, "routes/api.php": `<?php\n${USES}Route::get('b', fn () => 1);`, "routes/admin.php": `<?php\n${USES}Route::get('c', fn () => 1);`, "routes/console.php": `<?php\n${USES}Route::get('never', fn () => 1);` };
    const boot = (more: string) => `<?php\nuse Illuminate\\Support\\Facades\\Route;\nreturn Application::configure(basePath: dirname(__DIR__))->withRouting(web: __DIR__.'/../routes/web.php', api: __DIR__.'/../routes/api.php', commands: __DIR__.'/../routes/console.php', health: '/up', ${more} then: function () { Route::prefix('admin')->group(base_path('routes/admin.php')); })->create();`;
    expect(list(await read({ ...files, "bootstrap/app.php": boot("") }))).toEqual(["GET /a", "GET /admin/c", "GET /api/b", "GET /up"]);
    expect(list(await read({ ...files, "bootstrap/app.php": boot("apiPrefix: 'api/v1',") }))).toContain("GET /api/v1/b");
  });
  it("starts at the service providers of an older app, with its namespace", async () => {
    const provider = "<?php\nnamespace App\\Providers;\nuse Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\nuse Illuminate\\Support\\Facades\\Route;\nclass RouteServiceProvider extends ServiceProvider {\n  protected $namespace = 'App\\Http\\Controllers';\n  public function map() { Route::prefix('v2')->namespace($this->namespace)->group(base_path('routes/api.php')); }\n}";
    const reading = await read({ "app/Providers/RouteServiceProvider.php": provider, "routes/api.php": `<?php\n${USES}Route::get('x', 'OrderController@show');`, ...controller("public function show() { Order::create([]); }") });
    expect(list(reading)).toEqual(["GET /v2/x"]);
    expect(reading.routes[0]?.changes).toContain("Order::create");
  });
  it("finds files that are loaded by a pattern, and says so when it cannot", async () => {
    const more = { "routes/parts/one.php": `<?php\n${USES}Route::get('one', fn () => 1);`, "routes/parts/two.php": `<?php\n${USES}Route::get('two', fn () => 1);` };
    const globbed = await web("foreach (glob(__DIR__.'/parts/*.php') as $file) { require $file; }", more);
    expect(list(globbed)).toEqual(["GET /one", "GET /two"]);
    const lost = await read({ "routes/api_partner.php": `<?php\n${USES}Route::get('p', fn () => Order::create([]));` });
    expect(list(lost)).toEqual(["GET /api/p", "GET /p"]);
    expect(lost.laravel?.missed.join()).toContain("api_partner.php");
  });
  it("keeps an address that is only partly known, and says so", async () => {
    const reading = await web("Route::prefix(config('shop.path'))->group(function () { Route::get('x', fn () => Order::create([])); });\nRoute::get($unknown.'/y', fn () => Order::create([]));\nRoute::passkeys();", { "config/shop.php": "<?php\nreturn ['path' => env('SHOP_PATH', 'store')];" });
    expect(list(reading)).toEqual(["GET /{unknown}/y", "GET /store/x"]);
    expect(reading.laravel?.missed).toHaveLength(3);
    expect(sourceReason(reading.changes, "/whatever/y")).not.toBeNull();
  });
});

describe("a Laravel route that changes something on a GET", () => {
  it("is found by what it does", async () => {
    for (const [body, why] of [
      ["Order::create(['a' => 1]);", "Order::create"],
      ["$order->seen = true; $order->save();", "$order->save"],
      ["Order::query()->where('id', 1)->update(['seen' => true]);", "Order::update"],
      ["DB::table('orders')->where('id', 1)->delete();", "DB::delete(orders)"],
      ["DB::table('orders')->insert([]);", "DB::insert(orders)"],
      ["DB::update('update orders set seen = 1 where id = ?', [1]);", "SQL UPDATE orders"],
      ["DB::statement($sql);", "DB::statement"],
      ["$user->roles()->sync([1]);", "$user->roles->sync"],
      ["auth()->user()->update(['seen' => now()]);", "auth->user->update"],
      ["request()->user()->tokens()->delete();", "request->tokens->delete"],
      ["$request->user()->notifications->markAsRead();", "$request->notifications->markAsRead"],
      ["$order->increment('views');", "$order->increment"],
      ["Mail::to($a)->send(new Invoice());", "Mail::send"],
      ["$user->notify(new Paid());", "$user->notify"],
      ["Http::withToken('x')->delete('https://a.test');", "a DELETE to another system"],
      ["$this->client->request('PUT', $url);", "a PUT to another system"],
      ["Storage::disk('s3')->delete($path);", "Storage::delete"],
      ["unlink($path);", "unlink"],
      ["Artisan::call('migrate');", "Artisan::call"],
      ["Auth::logout();", "Auth::logout"],
      ["$order->push();", "$order->push"],
      ["$user->charge(100, $card);", "$user->charge"],
      ["$user->newSubscription('a', 'b')->create($card);", "payment: $user->newSubscription->create"],
      ["\\Stripe\\Refund::create([]);", "payment: Refund::create"],
      ["$user->createToken('a')->plainTextToken;", "$user->createToken"],
      ["$user->assignRole('admin');", "$user->assignRole"],
      ["cancelOrder(1);", "cancelOrder"],
    ] as const) expect(await closure(body), body).toBe(`${why} in routes/web.php`);
  });
  it("and leaves alone what only reads, or only keeps something for a moment", async () => {
    for (const body of [
      "return Order::where('a', 1)->with('lines')->paginate();",
      "Cache::increment('a'); cache()->delete('b'); Cache::put('a', 1);",
      "session()->put('a', 1); session()->save(); $request->session()->regenerate();",
      "session()->invalidate(); session()->flush(); $request->session()->flush(); session()->forget('a');",
      "$day = \\Carbon\\Carbon::create(2020, 1, 1); $d = \\Illuminate\\Http\\Request::create('/');",
      "$list->push($one); collect([])->push(1);",
      "DB::statement('SET search_path TO a'); DB::select('select * from orders');",
      "return response()->download($path)->deleteFileAfterSend();",
      "$a = $order->deleteUrl(); $b = NumberFormatter::create('en', 1);",
      "$x = 'Order::create()'; // Order::create()",
      "Order::created(function ($order) { $order->touch(); });",
      "file_put_contents('php://output', $csv);",
      "if ($request->isMethod('post')) { Order::create([]); }",
      "if ($request->method() === 'DELETE') { $order->delete(); }",
      "if (! $request->isMethod('post')) { return view('form'); }\nOrder::create([]);",
    ]) expect(await closure(body), body).toBeUndefined();
    // The branch beside the one for GET counts too: Laravel answers a HEAD request by the same route, and it comes there.
    expect(await closure("if ($request->isMethod('get')) { Order::create([]); } else { $order->delete(); }")).toBe("Order::create in routes/web.php, $order->delete in routes/web.php");
  });
  it("only counts where a GET is answered", async () => {
    expect((await web("Route::post('/x', fn () => Order::create([]));")).changes).toEqual([]);
    expect((await web("Route::match(['get', 'post'], '/x', fn () => Order::create([]));")).changes).not.toEqual([]);
  });
  it("lets a line in a log and a session through, and lists them", async () => {
    const reading = await web("Route::get('/x', function () { AuditLog::create([]); DB::table('sessions')->update([]); });");
    expect(reading.changes).toEqual([]);
    expect(reading.places[0]?.passed).toEqual(["AuditLog::create in routes/web.php", "DB::update(sessions) in routes/web.php"]);
    expect(await closure("AuditLog::where('a', 1)->delete();")).toContain("AuditLog::delete");
  });
});

describe("a form that one Laravel handler shows and saves", () => {
  const FORM = "public function show(\\Illuminate\\Http\\Request $request) { if ($request->isMethod('post')) { Order::create($request->all()); return redirect('/x'); } return view('form'); }";
  it("is opened: the save is not counted on a GET, by the method that the code asks for", async () => {
    for (const body of [
      "if ($request->isMethod('post') && $request->filled('name')) { Order::create([]); }",
      "if ($request->isMethod('post')) Order::create([]);",
      "$request->isMethod('post') && Order::create([]);",
      "if (request()->isMethod('PUT')) { $order->save(); }",
      "if (Request::isMethod('post')) { Order::create([]); }",
      "if ($request->getMethod() === 'POST') { Order::create([]); }",
      "if ($request->method() == 'PATCH') { $order->save(); } elseif ($request->method() === 'DELETE') { $order->delete(); }",
      "if ($request->method() !== 'POST') { return view('form'); }\nOrder::create([]);",
      "if (!$request->isMethod('post')) return view('form');\nOrder::create([]);",
      "if (!empty($_POST)) { Order::create([]); }",
      "if (isset($_POST['name'])) { Order::create([]); }",
      "$sent = $_POST;\nif ($sent) { Order::create($sent); }",
    ]) expect(await closure(body, {}, "\\Illuminate\\Http\\Request $request"), body).toBeUndefined();
  });
  it("also behind Route::match and Route::any, in a controller and in what it calls", async () => {
    for (const route of ["Route::match(['get', 'post'], '/x', [OrderController::class, 'show']);", "Route::any('/x', [OrderController::class, 'show']);"]) expect((await web(route, controller(FORM))).changes, route).toEqual([]);
    const helper = "public function show(\\Illuminate\\Http\\Request $request) { $this->keep($request); return view('form'); }\nprivate function keep($request) { if ($request->isMethod('post')) { Order::create([]); } }";
    expect((await web("Route::any('/x', [OrderController::class, 'show']);", controller(helper))).changes).toEqual([]);
  });
  it("stays refused where a request that only reads can come to the save", async () => {
    for (const [body, why] of [
      // A way of paying is no method of a request.
      ["if ($payment->method() === 'card') { Order::create([]); }", "Order::create"],
      ["if ($request->isMethod('get')) { return 1; }\nOrder::create([]);", "Order::create"],
      ["if ($request->isMethod('post') || $request->has('save')) { Order::create([]); }", "Order::create"],
      // Laravel fills this from a JSON body, whatever the method.
      ["if ($request->post()) { Order::create([]); }", "Order::create"],
      ["if ($request->post('name')) { Order::create([]); }", "Order::create"],
      ["if (! $request->isMethod('post')) { logger('seen'); }\nOrder::create([]);", "Order::create"],
      ["if ($request->has('name')) { Order::create([]); }", "Order::create"],
      ["$request->validate(['name' => 'required']);\nOrder::create([]);", "Order::create"],
      ["if ($request->isMethod('post')) { logger('sent'); }\nOrder::create([]);", "Order::create"],
    ] as const) expect(await closure(body, {}, "\\Illuminate\\Http\\Request $request"), body).toBe(`${why} in routes/web.php`);
  });
});

describe("the caller's own session in Laravel", () => {
  it("changes nothing for anybody else, and clearing it is listed as let through", async () => {
    const reading = await web("Route::get('/x', function () { session()->put('seen', 1); session()->flush(); request()->session()->invalidate(); session()->regenerate(); });");
    expect(reading.changes).toEqual([]);
    expect(reading.places[0]?.passed).toEqual(["session->flush in routes/web.php", "session->invalidate in routes/web.php"]);
  });
  it("is not the sessions of others, and not the account", async () => {
    expect(await closure("DB::table('sessions')->where('user_id', $id)->delete();")).toBe("DB::delete(sessions) in routes/web.php");
    expect(await closure("Auth::logout();")).toBe("Auth::logout in routes/web.php");
    expect(await closure("Auth::logoutOtherDevices($password);")).toBe("Auth::logoutOtherDevices in routes/web.php");
  });
});

describe("it is followed", () => {
  const service = (more = "") => ({ "app/Services/Orders.php": php("App\\Services", `class Orders${more}\n{\n  public function look() { return 1; }\n  public function settle($id) { $this->inner($id); }\n  private function inner($id) { Order::where('id', $id)->update([]); }\n}`) });
  const WHY = "Order::update in app/Services/Orders.php";
  it("into services, however they come in", async () => {
    const use = "use App\\Services\\Orders;";
    for (const methods of [
      "public function __construct(private readonly Orders $orders) {}\npublic function show() { $this->orders->settle(1); }",
      "protected Orders $orders;\npublic function show() { $this->orders->settle(1); }",
      "public function __construct(Orders $o) { $this->orders = $o; }\npublic function show() { $this->orders->settle(1); }",
      "public function show(Orders $orders) { $orders->settle(1); }",
      "public function show() { $o = new Orders(); $o->settle(1); }",
      "public function show() { (new Orders())->settle(1); }",
      "public function show() { app(Orders::class)->settle(1); }",
      "public function show() { $list->each(fn (Orders $o) => $o->settle(1)); }",
      "public function show() { array_map([$this, 'one'], $a); }\nprivate function one(Orders $o) { $o->settle(1); }",
    ]) expect(await show(methods, service(), use), methods).toBe(WHY);
    expect(await show("public function show(Orders $orders) { return $orders->look(); }", service(), use)).toBeUndefined();
  });
  it("through interfaces, parents, traits, helpers and facades", async () => {
    const contract = { "app/Contracts/Settles.php": php("App\\Contracts", "interface Settles { public function settle($id); }") };
    expect(await show("public function show(Settles $s) { $s->settle(1); }", { ...contract, ...service(" implements \\App\\Contracts\\Settles") }, "use App\\Contracts\\Settles;")).toBe(WHY);
    const parent = { "app/Http/Controllers/Controller.php": php("App\\Http\\Controllers", "abstract class Controller\n{\n  use Counts;\n  public function show() { $this->hook(); }\n  protected function hook() {}\n}"), "app/Http/Controllers/Counts.php": php("App\\Http\\Controllers", "trait Counts { function count() { Order::increment('n'); } }") };
    // The method of the child runs, where the parent calls it.
    expect(await show("protected function hook() { $this->count(); }", parent)).toBe("Order::increment in app/Http/Controllers/Counts.php");
    expect(await show("protected function hook() { parent::hook(); }", parent)).toBeUndefined();
    expect(await show("public function show() { settle_all(); }", { "app/helpers.php": "<?php\nif (! function_exists('settle_all')) { function settle_all() { \\App\\Models\\Order::query()->delete(); } }" })).toContain("Order::delete in app/helpers.php");
    const facade = { "app/Facades/Shop.php": php("App\\Facades", "class Shop extends \\Illuminate\\Support\\Facades\\Facade { protected static function getFacadeAccessor() { return \\App\\Services\\Orders::class; } }") };
    expect(await show("public function show() { Shop::settle(1); }", { ...facade, ...service() }, "use App\\Facades\\Shop;")).toBe(WHY);
  });
  it("into models, jobs, events, form requests, resources and views", async () => {
    const at = (file: string) => `$this->save in ${file}`;
    expect(await show("public function show(Order $order) { $order->markSeen(); }", MODEL)).toBe(at("app/Models/Order.php"));
    expect(await show("public function show() { $order = Order::find(1); $order->markSeen(); }", MODEL)).toBe(at("app/Models/Order.php"));
    expect(await show("public function show() { $this->thing()->markSeen(); }", MODEL)).toBe(at("app/Models/Order.php"));
    expect(await show("public function show(Order $order) { $order->total(); }", MODEL)).toBeUndefined();
    const job = { "app/Jobs/Settle.php": php("App\\Jobs", "class Settle { public function handle() { Order::query()->update([]); } }") };
    for (const call of ["Settle::dispatch();", "dispatch(new Settle());", "Settle::dispatchSync();"]) expect(await show(`public function show() { ${call} }`, job, "use App\\Jobs\\Settle;"), call).toBe("Order::update in app/Jobs/Settle.php");
    const event = { "app/Events/Seen.php": php("App\\Events", "class Seen {}"), "app/Listeners/Count.php": php("App\\Listeners", "class Count { public function handle(Seen $event) { Order::increment('n'); } }", "use App\\Events\\Seen;") };
    for (const call of ["event(new Seen());", "Seen::dispatch();"]) expect(await show(`public function show() { ${call} }`, event, "use App\\Events\\Seen;"), call).toBe("Order::increment in app/Listeners/Count.php");
    const request = { "app/Http/Requests/Ask.php": php("App\\Http\\Requests", "class Ask extends \\Illuminate\\Foundation\\Http\\FormRequest { public function authorize() { Order::increment('asked'); return true; } }") };
    expect(await show("public function show(Ask $request) { return 1; }", request, "use App\\Http\\Requests\\Ask;")).toContain("Ask.php");
    const resource = { "app/Http/Resources/OrderResource.php": php("App\\Http\\Resources", "class OrderResource extends \\Illuminate\\Http\\Resources\\Json\\JsonResource { public function toArray($r) { $this->resource->increment('seen'); } }") };
    expect(await show("public function show() { return new OrderResource(1); }", resource, "use App\\Http\\Resources\\OrderResource;")).toContain("OrderResource.php");
    const views = { "resources/views/orders/show.blade.php": "@extends('layouts.app')\n<p>Order::create()</p>", "resources/views/layouts/app.blade.php": "<x-bell />", "resources/views/components/bell.blade.php": "{{ auth()->user()->unreadNotifications->markAsRead() }}" };
    expect(await show("public function show() { return view('orders.show'); }", views)).toBe("auth->unreadNotifications->markAsRead in resources/views/components/bell.blade.php");
  });
  it("into Livewire pages, as they run when they are opened", async () => {
    const page = (body: string) => ({ "app/Livewire/Cart.php": php("App\\Livewire", `class Cart extends \\Livewire\\Component { ${body} }`) });
    const run = async (body: string) => (await web("Route::get('/x', \\App\\Livewire\\Cart::class);", page(body))).routes[0]?.changes;
    expect(await run("public function mount() { Order::create([]); }")).toContain("Order::create");
    expect(await run("public function buy() { Order::create([]); } public function render() { return 1; }")).toBeUndefined();
  });
  it("and stops saying it is sure where there is too much", async () => {
    const reading = await web("Route::get('/x', [\\App\\Package\\Gone::class, 'show']);");
    expect(reading.laravel?.elsewhere).toBe(1);
    expect(sourceSentences(summariseSource(reading)).join(" ")).toContain("Laravel routes whose code is in an installed package, and was not read: 1.");
  });
});

describe("middleware and service providers", () => {
  const seen = (file: string, name: string, body = "Order::increment('seen');") => ({ [file]: php("App\\Http\\Middleware", `class ${name} { public function handle($request, $next) { ${body} return $next($request); } }`) });
  const gate = seen("app/Http/Middleware/Seen.php", "Seen");
  const routes = "Route::middleware('seen')->group(function () { Route::get('/a', fn () => 1); Route::post('/p', fn () => 1); });\nRoute::get('/b', fn () => 1);";
  const boot = (body: string) => ({ "bootstrap/app.php": `<?php\nuse App\\Http\\Middleware\\Seen;\nreturn Application::configure()->withRouting(web: __DIR__.'/../routes/web.php')->withMiddleware(function ($middleware) { ${body} })->create();` });
  const refused = async (reading: ReturnType<typeof web>) => (await reading).changes.filter((one) => !one.route.startsWith("/index.php")).map((one) => one.route);
  it("count for the routes that they are put before", async () => {
    expect(await refused(web(routes, { ...gate, ...boot("$middleware->alias(['seen' => Seen::class]);") }))).toEqual(["/a"]);
    expect(await refused(web(routes, { ...gate, ...boot("$middleware->web(append: [Seen::class]);") }))).toEqual(["/a", "/b"]);
    expect(await refused(web(routes, { ...gate, ...boot("$middleware->append(Seen::class);") }))).toEqual(["/{path}"]);
    expect(await refused(web(routes, { ...gate, ...boot("$middleware->web(remove: [Seen::class]);") }))).toEqual([]);
    const kernel = (what: string) => ({ "app/Http/Kernel.php": php("App\\Http", `class Kernel extends \\Illuminate\\Foundation\\Http\\Kernel { ${what} }`) });
    expect(await refused(web(routes, { ...gate, ...kernel("protected $middlewareGroups = ['web' => ['seen']]; protected $routeMiddleware = ['seen' => \\App\\Http\\Middleware\\Seen::class];") }))).toEqual(["/a", "/b"]);
    expect(await refused(web(routes, { ...gate, ...kernel("protected $middleware = [\\App\\Http\\Middleware\\Seen::class];") }))).toEqual(["/{path}"]);
  });
  it("are found on a route, in a controller, and not where they are taken off", async () => {
    expect(await refused(web("Route::get('/a', fn () => 1)->middleware([\\App\\Http\\Middleware\\Seen::class]);", gate))).toEqual(["/a"]);
    expect(await refused(web("Route::get('/a', [OrderController::class, 'show']);", { ...gate, ...controller("public function __construct() { $this->middleware(\\App\\Http\\Middleware\\Seen::class); }\npublic function show() {}") }))).toEqual(["/a"]);
    expect(await refused(web("Route::middleware(\\App\\Http\\Middleware\\Seen::class)->group(function () { Route::get('/a', fn () => 1)->withoutMiddleware(\\App\\Http\\Middleware\\Seen::class); });", gate))).toEqual([]);
  });
  it("and the constructor of a controller runs before its method", async () => {
    expect(await show("public function __construct() { Order::increment('asked'); }\npublic function show() {}")).toContain("Order::increment");
  });
  it("may sign out an account that is not allowed on, but a route may not", async () => {
    const out = seen("app/Http/Middleware/Seen.php", "Seen", "if ($request->user()->blocked) { Auth::logout(); $request->session()->invalidate(); }");
    expect(await refused(web("Route::get('/a', fn () => 1)->middleware(\\App\\Http\\Middleware\\Seen::class);", out))).toEqual([]);
  });
  it("count for every address where a provider writes as the app starts, and not for what it keeps for later", async () => {
    const provider = (body: string) => ({ "app/Providers/AppServiceProvider.php": php("App\\Providers", `class AppServiceProvider extends \\Illuminate\\Support\\ServiceProvider { public function boot() { ${body} } }`) });
    expect(await refused(web(routes, provider("Order::firstOrCreate([]);")))).toEqual(["/{path}"]);
    expect(await refused(web(routes, provider("Order::created(function ($o) { $o->save(); }); Gate::define('a', fn ($u) => $u->save()); Event::listen(X::class, [OrderController::class, 'x']);")))).toEqual([]);
  });
});

describe("what the proxy is told", () => {
  const WRITE = "fn () => Order::create([])";
  it("goes by the first route that fits, as Laravel does", async () => {
    const first = await web(`Route::get('/orders/export', fn () => 1);\nRoute::get('/orders/{id}', ${WRITE});`, BOOT);
    expect(sourceReason(first.changes, "/orders/export")).toBeNull();
    expect(sourceReason(first.changes, "/orders/7")).not.toBeNull();
    // Written after it, it is never reached.
    const last = await web(`Route::get('/orders/{id}', ${WRITE});\nRoute::get('/orders/export', fn () => 1);`, BOOT);
    expect(sourceReason(last.changes, "/orders/export")).not.toBeNull();
  });
  it("makes no exception between files that are loaded apart, whose order is not known", async () => {
    const provider = "<?php\nnamespace App\\Providers;\nclass MoreServiceProvider extends \\Illuminate\\Support\\ServiceProvider { public function boot() { $this->loadRoutesFrom(base_path('routes/more.php')); } }";
    const reading = await web("Route::get('/orders/export', fn () => 1);", { ...BOOT, "app/Providers/MoreServiceProvider.php": provider, "routes/more.php": `<?php\n${USES}Route::get('/orders/{id}', ${WRITE});` });
    expect(list(reading)).toEqual(["GET /orders/{id}", "GET /orders/export"]);
    expect(sourceReason(reading.changes, "/orders/export")).not.toBeNull();
  });
  it("makes no exception of a route that may not fit or may not be there", async () => {
    for (const route of [
      "Route::post('/orders/{any}', fn () => 1);",
      "Route::get('/orders/{any}', fn () => 1)->where('any', '[0-9]+');",
      "Route::get('/orders/{any}', fn () => 1)->whereNumber('any');",
      "Route::pattern('any', '[0-9]+');\nRoute::get('/orders/{any}', fn () => 1);",
      "if (config('x')) { Route::get('/orders/{any}', fn () => 1); }",
      "Route::domain('a.test')->group(function () { Route::get('/orders/{any}', fn () => 1); });",
    ]) expect(sourceReason((await web(`${route}\nRoute::get('/orders/{id}', ${WRITE});`, BOOT)).changes, "/orders/x"), route).not.toBeNull();
  });
  it("covers the same page behind index.php, and below a folder", async () => {
    const files = { "routes/web.php": `<?php\n${USES}Route::get('/shop/x', ${WRITE});\nRoute::get('/y', ${WRITE});` };
    const plain = (await read(files)).changes;
    for (const address of ["/y", "/index.php/y", "/index.php/shop/x", "/Y/"]) expect(sourceReason(plain, address), address).not.toBeNull();
    expect(sourceReason(plain, "/z")).toBeNull();
    const below = await read(files, [], "/apps/one/public/");
    expect(sourceReason(below.changes, "/apps/one/public/y")).not.toBeNull();
    expect(sourceReason(below.changes, "/apps/one/public/index.php/y")).not.toBeNull();
    expect(list(below)).toContain("GET /apps/one/public/y");
    // Here the path is a part of the app.
    expect(sourceReason((await read(files, [], "/shop")).changes, "/y")).not.toBeNull();
  });
  it("tells the proxy every route by a command when there are more than its settings hold, and refuses everything only beyond that", async () => {
    const many = Array.from({ length: 1500 }, (_, i) => `Route::get('/a-rather-long-address/number-${i}', fn () => Order::where(${i})->update([${i}]));`).join("\n");
    const reading = await web(many);
    expect(reading.laravel?.crowded).toBe(false);
    expect(sourceReason(reading.changes, "/anything")).toBeNull();
    expect(sourceReason(reading.changes, "/a-rather-long-address/number-1499")).not.toBeNull();
    const placed = placeChanges(reading.changes);
    expect(placed.inSettings).toEqual([]);
    expect(placed.later).toEqual(reading.changes);
    // A short list goes in the settings, as before.
    expect(placeChanges(reading.changes.slice(0, 3))).toEqual({ inSettings: reading.changes.slice(0, 3), later: null });
    // Beyond what a command carries, the scan is not started.
    const huge = Array.from({ length: 60_000 }, (_, i) => ({ route: `/a-rather-long-address-of-an-application/number-${i}`, why: "Order::update in app/Http/Controllers/OrderController.php" }));
    expect(() => placeChanges(huge)).toThrow(/the scan was not started/);
    expect(sourceSentences(summariseSource({ ...reading, laravel: { ...(reading.laravel as NonNullable<typeof reading.laravel>), crowded: true } })).join(" ")).toContain("so it refused every address");
  });
  it("lists a function that many routes come to once, and a person can allow it there", async () => {
    const files = { "routes/web.php": `<?php\n${USES}${Array.from({ length: 12 }, (_, i) => `Route::get('/r${i}', fn () => bump());`).join("\n")}\nRoute::get('/r0/gone', fn () => [bump(), Order::where(1)->delete()]);`, "app/helpers.php": "<?php\nfunction bump() { \\App\\Models\\Order::increment('n'); }" };
    const shared = (await read(files)).places.filter((one) => one.writes.length > 0);
    expect(shared.map((one) => [one.place, one.routes.length])).toEqual([["/r0/gone", 1], ["app/helpers.php", 13]]);
    const allowed = await read(files, [{ place: "app/helpers.php", writes: ["Order::increment in app/helpers.php"], reason: "Only counts." }]);
    expect(allowed.routes.filter((one) => one.changes).map((one) => one.template)).toEqual(["/r0/gone"]);
  });
  it("says the way from the route to the write, also for what many routes share", async () => {
    const service = { "app/Services/Orders.php": php("App\\Services", "class Orders\n{\n  public function settle($id) { $this->inner($id); }\n  private function inner($id) { Order::where('id', $id)->update([]); }\n}") };
    const reading = await web("Route::get('/x', [OrderController::class, 'show']);\nRoute::get('/y', fn () => Order::create([]));", { ...controller("public function show(Orders $orders) { $orders->settle(1); }", "use App\\Services\\Orders;"), ...service });
    const told = summariseSource(reading).changingRoutes;
    expect(told.find((one) => one.route === "/x")?.ways).toEqual([{ write: "Order::update in app/Services/Orders.php", by: ["OrderController::show in app/Http/Controllers/OrderController.php", "Orders::settle in app/Services/Orders.php", "Orders::inner in app/Services/Orders.php"] }]);
    // A write in the code of the route itself needs no way.
    expect(told.find((one) => one.route === "/y")?.ways).toBeUndefined();
    expect(sayWay(told.find((one) => one.route === "/x")?.ways?.[0] ?? { write: "", by: [] })).toBe("The way to Order::update: OrderController::show in app/Http/Controllers/OrderController.php, then Orders::settle in app/Services/Orders.php, then Orders::inner in app/Services/Orders.php.");
    const many = { "routes/web.php": `<?php\n${USES}${Array.from({ length: 12 }, (_, i) => `Route::get('/r${i}', fn () => bump());`).join("\n")}`, "app/helpers.php": "<?php\nfunction bump() { \\App\\Models\\Order::increment('n'); }" };
    const [shared] = summariseSource(await read(many)).changingRoutes;
    expect(shared).toMatchObject({ route: "app/helpers.php", covers: 12, allowable: true, ways: [{ write: "Order::increment in app/helpers.php", by: ["routes/web.php", "bump in app/helpers.php"] }] });
  });
  it("may only be allowed where nothing is taken away, paid or sent", () => {
    for (const write of ["Order::create", "$order->save", "Order::updateOrCreate", "DB::update(orders)", "$user->roles->attach", "$user->unreadNotifications->markAsRead", "proc_open", "shell_exec"]) expect(mayAllow(`${write} in a.php`), write).toBe(true);
    for (const write of ["Order::delete", "$user->roles->sync", "$order->forceDelete", "payment: $user->newSubscription->create", "payment: Refund::create", "Mail::send", "$user->notify", "Artisan::call", "DB::statement", "Auth::logout", "unlink", "Storage::put", "a PUT to another system", "$user->charge"]) expect(mayAllow(`${write} in a.php`), write).toBe(false);
  });
  it("says what it could not see", async () => {
    const reading = await read({ "composer.json": '{"require":{"laravel/framework":"^11","laravel/fortify":"^1"}}', "routes/web.php": `<?php\n${USES}Route::get('/a', fn () => 1);\nAuth::routes();` });
    const text = sourceSentences(summariseSource(reading)).join(" ");
    for (const part of ["1 route read", "not fully understood: 1 (Auth::routes() in routes/web.php)", "laravel/fortify", "does not rule it out"]) expect(text).toContain(part);
  });
  it("holds back a real request, and lets the others through", async () => {
    const asked: string[] = [];
    const app = http.createServer((req, res) => {
      asked.push(req.url ?? "");
      res.end("ok");
    });
    const listen = (server: http.Server) => new Promise<number>((done) => server.listen(0, "127.0.0.1", () => done((server.address() as AddressInfo).port)));
    const port = await listen(app);
    const { changes } = await web(`Route::get('/orders/recent', fn () => 1);\nRoute::get('/orders/{id}', [OrderController::class, 'show']);`, { ...controller("public function show(Order $order) { $order->markSeen(); }"), ...MODEL, ...BOOT });
    const log: ProxyLogEntry[] = [];
    const proxy = createEgressProxy({ allow: [{ host: "127.0.0.1", port }], sourceChanges: changes }, (entry) => log.push(entry), undefined, { learned: new Map() });
    const through = await listen(proxy);
    const open = (address: string) => new Promise<number>((done, fail) => http.get({ host: "127.0.0.1", port: through, path: `http://127.0.0.1:${port}${address}` }, (res) => void res.resume().on("end", () => done(res.statusCode ?? 0))).on("error", fail));
    try {
      expect([await open("/orders/recent"), await open("/orders/7"), await open("/index.php/orders/7"), await open("/orders/%37")]).toEqual([200, 403, 403, 403]);
      expect(asked).toEqual(["/orders/recent"]);
      expect(log.find((entry) => entry.decision === "deny")?.reason).toContain("$this->save in app/Models/Order.php");
    } finally {
      app.close();
      proxy.close();
    }
  });
});
