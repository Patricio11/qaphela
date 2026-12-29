import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";

/**
 * Source folders with known answers for the framework packs (scanner-images/opengrep/packs): one in
 * the form of a Next.js app and one in the form of a Laravel app. They are written out when a test
 * needs them. Nothing of them is ever run: the rules read them as text.
 *
 * As for the general rules, every mistake is planted once, in a file of its own, and beside it stands
 * the same code written the safe way. A rule must report the first and say nothing of the second.
 */

const NEXT = {
  "package.json": `{ "name": "planted-next", "dependencies": { "next": "15.0.0", "react": "19.0.0" } }\n`,
  "lib/pay.ts": `export const pay = {
  publishable: process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY,
  secret: process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY,
};
`,
  "lib/pay-safe.ts": `export const pay = {
  publishable: process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY,
  secret: process.env.STRIPE_SECRET_KEY,
};
`,
  "components/note.tsx": `export function Note({ note }: { note: { body: string } }) {
  return <div dangerouslySetInnerHTML={{ __html: note.body }} />;
}
`,
  "components/note-safe.tsx": `import DOMPurify from "isomorphic-dompurify";

export function Note({ note }: { note: { body: string } }) {
  return (
    <section>
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(note.body) }} />
      <p>{note.body}</p>
    </section>
  );
}
`,
  "app/api/preview/route.ts": `export async function GET(request: Request) {
  const target = new URL(request.url).searchParams.get("url") ?? "";
  const answer = await fetch(target);
  return Response.json({ status: answer.status });
}
`,
  "app/api/preview-safe/route.ts": `const PAGES: Record<string, string> = { docs: "https://docs.example.test/", status: "https://status.example.test/" };

export async function GET(request: Request) {
  const name = new URL(request.url).searchParams.get("page") ?? "docs";
  const answer = await fetch(PAGES[name] ?? PAGES.docs);
  return Response.json({ status: answer.status });
}
`,
  "app/orders/actions.ts": `"use server";

import { db } from "@/lib/db";

export async function cancelOrder(id: string) {
  await db.orders.update({ where: { id }, data: { state: "cancelled" } });
}
`,
  "app/orders/actions-safe.ts": `"use server";

import { auth } from "@/lib/auth";
import { db } from "@/lib/db";

export async function cancelOrder(id: string) {
  const session = await auth();
  if (!session) throw new Error("Not signed in.");
  await db.orders.update({ where: { id, owner: session.user.id }, data: { state: "cancelled" } });
}

export async function listStates() {
  return ["open", "cancelled"];
}
`,
  "app/api/orders/route.ts": `import { db } from "@/lib/db";

export async function GET() {
  return Response.json(await db.orders.findMany());
}

export async function DELETE(request: Request) {
  const { id } = await request.json();
  await db.orders.delete({ where: { id } });
  return new Response(null, { status: 204 });
}
`,
  "app/api/orders-safe/route.ts": `import { getSession } from "@/lib/auth";
import { db } from "@/lib/db";

export async function DELETE(request: Request) {
  const session = await getSession();
  if (!session) return new Response(null, { status: 401 });
  const { id } = await request.json();
  await db.orders.delete({ where: { id, owner: session.user.id } });
  return new Response(null, { status: 204 });
}
`,
};

/**
 * For the check of what the middleware covers (lib/engine/middleware-gap.ts). The middleware asks who
 * the caller is and names where it runs. Left out by it:
 *   /api/orders          deletes, and has no check of its own           reported
 *   /dashboard/billing   lies beside pages that are covered             reported, less sure
 *   /dashboard/help      a layout around it asks who the caller is      nothing to report
 *   /api/orders-safe     asks who the caller is itself                  nothing to report
 *   /login               open on purpose                                nothing to report
 *   /api/preview         only reads, and lies beside nothing covered    nothing to report
 *   /api/exports         changes, and the function it calls checks nothing    reported
 *   /api/refunds         changes, and calls a function of the project that asks who the caller is    nothing to report
 */
const NEXT_ROUTES = {
  "middleware.ts": `import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

export async function middleware(request: NextRequest) {
  const token = await getToken({ req: request });
  if (!token) return NextResponse.redirect(new URL("/login", request.url));
  return NextResponse.next();
}

export const config = { matcher: ["/dashboard", "/dashboard/settings/:path*", "/api/admin/:path*"] };
`,
  "app/login/page.tsx": `export default function Login() {
  return <form method="post" action="/api/auth/callback/credentials"><input name="email" /><button>Sign in</button></form>;
}
`,
  "app/dashboard/page.tsx": `export default function Dashboard() {
  return <h1>Dashboard</h1>;
}
`,
  "app/dashboard/settings/page.tsx": `export default function Settings() {
  return <h1>Settings</h1>;
}
`,
  "app/dashboard/billing/page.tsx": `import { db } from "@/lib/db";

export default async function Billing() {
  const invoices = await db.invoices.findMany();
  return <ul>{invoices.map((one) => <li key={one.id}>{one.total}</li>)}</ul>;
}
`,
  "app/dashboard/help/layout.tsx": `import { redirect } from "next/navigation";
import { auth } from "@/lib/auth";

export default async function HelpLayout({ children }: { children: React.ReactNode }) {
  if (!(await auth())) redirect("/login");
  return <section>{children}</section>;
}
`,
  "app/dashboard/help/page.tsx": `export default function Help() {
  return <h1>Help</h1>;
}
`,
  "app/api/admin/users/route.ts": `import { db } from "@/lib/db";

export async function GET() {
  return Response.json(await db.users.findMany());
}
`,
  "lib/session.ts": `import { getServerSession } from "next-auth";

export async function requireMember() {
  const session = await getServerSession();
  if (!session) throw new Response(null, { status: 401 });
  return session;
}
`,
  "lib/audit.ts": `export function logCall(name: string) {
  console.log("called", name);
}
`,
  "app/api/refunds/route.ts": `import { cancelRefund } from "@/lib/refunds";
import { requireMember } from "@/lib/session";

export async function POST(request: Request) {
  await requireMember();
  const { id } = await request.json();
  await cancelRefund(id);
  return new Response(null, { status: 204 });
}
`,
  "app/api/exports/route.ts": `import { logCall } from "@/lib/audit";
import { startExport } from "@/lib/exports";

export async function POST(request: Request) {
  logCall("export");
  const { table } = await request.json();
  return Response.json(await startExport(table));
}
`,
};
Object.assign(NEXT, NEXT_ROUTES);

/** What the check of the middleware must report in the Next.js folder, and nothing else. */
export const PLANTED_GAPS = [
  { route: "/api/exports", file: "app/api/exports/route.ts", line: 4, why: "changes", confidence: "medium" },
  { route: "/api/orders", file: "app/api/orders/route.ts", line: 7, why: "changes", confidence: "medium" },
  { route: "/dashboard/billing", file: "app/dashboard/billing/page.tsx", line: 3, why: "beside", confidence: "low" },
];

/**
 * For the check of the middleware that each Laravel route carries (lib/engine/laravel-gap.ts). The app
 * asks who the caller is with `auth` and `verified` on a group of routes.
 *
 *   /invoices                  in the group                                         nothing to report
 *   /invoices/{invoice}        deletes, outside the group, no check in its method   reported
 *   /invoices/{invoice}/pdf    outside the group, beside routes inside it           reported, less sure
 *   /refunds                   outside the group, its method calls authorize()      nothing to report
 *   /notes                     outside the group, its form request asks             nothing to report
 *   /tags                      outside the group, its form request says yes to all  reported
 *   /reports                   outside the group, its controller names `auth`       nothing to report
 *   /webhooks/payment          open on purpose                                      nothing to report by this check
 *                              It writes and asks for no proof of the sender, which another check reports (lib/engine/notify-gap.ts).
 *   /                          only reads, and lies beside nothing guarded          nothing to report
 */
const LARAVEL_ROUTES = {
  "bootstrap/app.php": `<?php

use Illuminate\\Foundation\\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')
    ->create();
`,
  "routes/web.php": `<?php

use App\\Http\\Controllers\\InvoiceController;
use App\\Http\\Controllers\\NoteController;
use App\\Http\\Controllers\\PaymentHookController;
use App\\Http\\Controllers\\RefundController;
use App\\Http\\Controllers\\SummaryController;
use Illuminate\\Support\\Facades\\Route;

Route::get('/', [SummaryController::class, 'home']);

Route::middleware(['auth', 'verified'])->group(function () {
    Route::get('/invoices', [InvoiceController::class, 'index']);
});

Route::delete('/invoices/{invoice}', [InvoiceController::class, 'destroy']);
Route::get('/invoices/{invoice}/pdf', [InvoiceController::class, 'pdf']);
Route::post('/refunds', [RefundController::class, 'store']);
Route::post('/notes', [NoteController::class, 'store']);
Route::post('/tags', [NoteController::class, 'tag']);
Route::post('/reports', [SummaryController::class, 'store']);
Route::post('/webhooks/payment', [PaymentHookController::class, 'store']);
`,
  "app/Http/Controllers/InvoiceController.php": `<?php

namespace App\\Http\\Controllers;

use App\\Models\\OrderSafe;

class InvoiceController extends Controller
{
    public function index()
    {
        return OrderSafe::query()->paginate();
    }

    public function destroy(int $invoice)
    {
        OrderSafe::destroy($invoice);
        return back();
    }

    public function pdf(int $invoice)
    {
        return response()->download(storage_path('invoices/' . $invoice . '.pdf'));
    }
}
`,
  "app/Http/Controllers/RefundController.php": `<?php

namespace App\\Http\\Controllers;

use App\\Models\\OrderSafe;

class RefundController extends Controller
{
    public function store(int $order)
    {
        $this->authorize('refund', OrderSafe::class);
        OrderSafe::destroy($order);
        return back();
    }
}
`,
  "app/Http/Controllers/NoteController.php": `<?php

namespace App\\Http\\Controllers;

use App\\Http\\Requests\\StoreNoteRequest;
use App\\Http\\Requests\\StoreTagRequest;
use App\\Models\\OrderSafe;

class NoteController extends Controller
{
    public function store(StoreNoteRequest $request)
    {
        OrderSafe::create($request->validated());
        return back();
    }

    public function tag(StoreTagRequest $request)
    {
        OrderSafe::create($request->validated());
        return back();
    }
}
`,
  "app/Http/Requests/StoreNoteRequest.php": `<?php

namespace App\\Http\\Requests;

use Illuminate\\Foundation\\Http\\FormRequest;

class StoreNoteRequest extends FormRequest
{
    public function authorize(): bool
    {
        return $this->user() !== null && $this->user()->can('write notes');
    }

    public function rules(): array
    {
        return ['item' => 'required|string'];
    }
}
`,
  "app/Http/Requests/StoreTagRequest.php": `<?php

namespace App\\Http\\Requests;

use Illuminate\\Foundation\\Http\\FormRequest;

class StoreTagRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return ['item' => 'required|string'];
    }
}
`,
  "app/Http/Controllers/SummaryController.php": `<?php

namespace App\\Http\\Controllers;

use App\\Models\\OrderSafe;

class SummaryController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth')->only('store');
    }

    public function home()
    {
        return view('note-safe', ['note' => OrderSafe::first(), 'notes' => OrderSafe::paginate()]);
    }

    public function store()
    {
        OrderSafe::create(['item' => 'summary', 'quantity' => 1]);
        return back();
    }
}
`,
  "app/Http/Controllers/PaymentHookController.php": `<?php

namespace App\\Http\\Controllers;

use App\\Models\\OrderSafe;

class PaymentHookController extends Controller
{
    public function store()
    {
        OrderSafe::create(['item' => 'paid', 'quantity' => 1]);
        return response()->noContent();
    }
}
`,
};

/** What the check of the route middleware must report in the Laravel folder, and nothing else. */
export const PLANTED_LARAVEL_GAPS = [
  { route: "/invoices/{invoice}", file: "app/Http/Controllers/InvoiceController.php", line: 14, why: "changes", confidence: "medium" },
  { route: "/invoices/{invoice}/pdf", file: "app/Http/Controllers/InvoiceController.php", line: 20, why: "beside", confidence: "low" },
  { route: "/tags", file: "app/Http/Controllers/NoteController.php", line: 17, why: "changes", confidence: "medium" },
];

const LARAVEL = {
  "composer.json": `{ "name": "planted/laravel", "require": { "php": "^8.2", "laravel/framework": "^11.0" } }\n`,
  artisan: `#!/usr/bin/env php\n<?php\n`,
  "app/Models/Order.php": `<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Order extends Model
{
    protected $guarded = [];
}
`,
  "app/Models/OrderSafe.php": `<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class OrderSafe extends Model
{
    protected $fillable = ['item', 'quantity'];
    protected $guarded = ['id', 'user_id'];
}
`,
  "app/Http/Controllers/ProfileController.php": `<?php

namespace App\\Http\\Controllers;

use Illuminate\\Http\\Request;

class ProfileController extends Controller
{
    public function update(Request $request)
    {
        $request->user()->update($request->all());
        return back();
    }
}
`,
  "app/Http/Controllers/ProfileSafeController.php": `<?php

namespace App\\Http\\Controllers;

use App\\Http\\Requests\\ProfileRequest;

class ProfileSafeController extends Controller
{
    public function update(ProfileRequest $request)
    {
        $request->user()->update($request->validated());
        return back();
    }
}
`,
  "app/Http/Controllers/ReportController.php": `<?php

namespace App\\Http\\Controllers;

use Illuminate\\Support\\Facades\\DB;

class ReportController extends Controller
{
    public function index(string $column)
    {
        return DB::table('orders')->orderByRaw($column . ' desc')->get();
    }
}
`,
  "app/Http/Controllers/ReportSafeController.php": `<?php

namespace App\\Http\\Controllers;

use Illuminate\\Support\\Facades\\DB;

class ReportSafeController extends Controller
{
    public function index(int $year)
    {
        return DB::table('orders')->whereRaw('year(created_at) = ?', [$year])->orderByRaw('created_at desc')->get();
    }
}
`,
  // For the general rules: a value that a Laravel request hands over. The pack's rule for raw queries leaves this line to them.
  "app/Http/Controllers/SearchController.php": `<?php

namespace App\\Http\\Controllers;

use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;

class SearchController extends Controller
{
    public function index(Request $request)
    {
        return DB::select("select id, name from items where name = '" . $request->input('name') . "'");
    }
}
`,
  "app/Http/Controllers/SearchSafeController.php": `<?php

namespace App\\Http\\Controllers;

use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;

class SearchSafeController extends Controller
{
    public function index(Request $request)
    {
        return DB::table('items')->where('name', $request->input('name'))->orderByRaw('name desc')->get();
    }
}
`,
  "resources/views/note.blade.php": `<article>
    <h1>{{ $note->title }}</h1>
    <div>{!! $note->body !!}</div>
</article>
`,
  "resources/views/note-safe.blade.php": `<article>
    <h1>{{ $note->title }}</h1>
    <div>{{ $note->body }}</div>
    <form method="post">{!! csrf_field() !!}</form>
    {!! $notes->links() !!}
</article>
`,
  "app/Http/Middleware/VerifyCsrfToken.php": `<?php

namespace App\\Http\\Middleware;

use Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken as Middleware;

class VerifyCsrfToken extends Middleware
{
    protected $except = [
        'api/*',
    ];
}
`,
  "app/Http/Middleware/VerifyCsrfTokenSafe.php": `<?php

namespace App\\Http\\Middleware;

use Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken as Middleware;

class VerifyCsrfTokenSafe extends Middleware
{
    protected $except = [
        'webhooks/payment',
    ];
}
`,
  "config/app.php": `<?php

return [
    'name' => env('APP_NAME', 'Planted'),
    'debug' => env('APP_DEBUG', true),
];
`,
  "config/app-safe.php": `<?php

return [
    'name' => env('APP_NAME', 'Planted'),
    'debug' => (bool) env('APP_DEBUG', false),
];
`,
};

/** What each pack must find: the rule, the file and the line. Nothing else may be reported in that folder. */
export const PLANTED_PACKS = {
  nextjs: [
    { rule: "next-public-secret", file: "lib/pay.ts", line: 3 },
    { rule: "next-html-not-cleaned", file: "components/note.tsx", line: 2 },
    { rule: "next-fetch-from-request", file: "app/api/preview/route.ts", line: 3 },
    { rule: "next-action-without-check", file: "app/orders/actions.ts", line: 5 },
    { rule: "next-handler-without-check", file: "app/api/orders/route.ts", line: 7 },
  ],
  laravel: [
    { rule: "laravel-model-unguarded", file: "app/Models/Order.php", line: 9 },
    { rule: "laravel-request-into-model", file: "app/Http/Controllers/ProfileController.php", line: 11 },
    { rule: "laravel-raw-query-joined", file: "app/Http/Controllers/ReportController.php", line: 11 },
    { rule: "laravel-blade-not-escaped", file: "resources/views/note.blade.php", line: 3 },
    { rule: "laravel-csrf-off", file: "app/Http/Middleware/VerifyCsrfToken.php", line: 9 },
    { rule: "laravel-debug-on-by-default", file: "config/app.php", line: 5 },
  ],
};

Object.assign(LARAVEL, LARAVEL_ROUTES);

const FILES = { nextjs: NEXT, laravel: LARAVEL };

/** What the general rules must find in the same folders, and nothing else. */
export const PLANTED_GENERAL = {
  nextjs: [],
  laravel: [{ rule: "php-sql-from-request", file: "app/Http/Controllers/SearchController.php", line: 12 }],
};

/**
 * Write the folder of one pack out under `root`. Returns `root`.
 * @param {string} root
 * @param {"nextjs" | "laravel"} pack
 */
export function writePackRepo(root, pack) {
  for (const [file, text] of Object.entries(FILES[pack])) {
    const at = path.join(root, file);
    mkdirSync(path.dirname(at), { recursive: true });
    writeFileSync(at, text);
  }
  return root;
}
