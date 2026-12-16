// @ts-check
import http from "node:http";

/**
 * An app as a Laravel repository would hold it, and a server that answers as that app would. The front
 * page links to every address. None of the names says what the address does: only the source does.
 *
 * `server.opened` is the app's own count of every address that was asked for.
 */

/** @type {Record<string, string>} */
export const LARAVEL_SOURCE = {
  "composer.json": '{ "require": { "laravel/framework": "^12.0", "laravel/fortify": "^1.0" }, "autoload": { "psr-4": { "App\\\\": "app/" } } }',
  "bootstrap/app.php":
    "<?php\nuse App\\Http\\Middleware\\CountMember;\nreturn Application::configure(basePath: dirname(__DIR__))\n  ->withRouting(web: __DIR__.'/../routes/web.php', api: __DIR__.'/../routes/api.php')\n  ->withMiddleware(function (Middleware $middleware) { $middleware->alias(['member' => CountMember::class]); })->create();",
  "routes/web.php":
    "<?php\nuse App\\Http\\Controllers\\BerthController;\nuse Illuminate\\Support\\Facades\\Route;\nRoute::view('/', 'home');\nRoute::get('/berths/map', [BerthController::class, 'map']);\nRoute::get('/berths/{berth}', [BerthController::class, 'show']);\nRoute::get('/tides', [BerthController::class, 'tides']);\nRoute::middleware('member')->prefix('club')->group(function () {\n  Route::get('/', fn () => view('home'));\n  Route::get('news', fn () => view('home'));\n});",
  "routes/api.php": "<?php\nuse App\\Http\\Controllers\\BerthController;\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/berths', [BerthController::class, 'map']);\nRoute::get('/rota', [BerthController::class, 'rota']);",
  "app/Http/Controllers/BerthController.php":
    "<?php\nnamespace App\\Http\\Controllers;\nuse App\\Models\\{Berth, VisitLog};\nuse App\\Services\\Harbour;\nclass BerthController {\n  public function __construct(private readonly Harbour $harbour) {}\n  public function map() { return Berth::all(); }\n  public function show(Berth $berth) { $this->harbour->hold($berth); return $berth; }\n  public function tides() { VisitLog::create(['page' => 'tides']); return view('home'); }\n  public function rota() { return $this->harbour->tidy(); }\n}",
  "app/Services/Harbour.php": "<?php\nnamespace App\\Services;\nuse App\\Models\\Berth;\nclass Harbour {\n  public function hold(Berth $berth): void { $berth->update(['held_until' => now()]); }\n  public function tidy() { return Berth::where('old', true)->delete(); }\n}",
  "app/Models/Berth.php": "<?php\nnamespace App\\Models;\nclass Berth extends \\Illuminate\\Database\\Eloquent\\Model {}",
  "app/Http/Middleware/CountMember.php": "<?php\nnamespace App\\Http\\Middleware;\nclass CountMember {\n  public function handle($request, $next) { \\App\\Models\\Berth::increment('members'); return $next($request); }\n}",
  "resources/views/home.blade.php": "<h1>Slipway</h1>",
};

/** In the source these change something, and nothing in their names or links says so. */
export const LARAVEL_CHANGES = ["/berths/7", "/index.php/berths/7", "/api/rota", "/club", "/club/news"];
export const LARAVEL_READS = ["/berths/map", "/tides", "/api/berths"];

/** As a web server would come to see it. A scanner also sends addresses that are none. @param {string} url */
function pathOf(url) {
  const path = (url.split(/[?#]/)[0] ?? "").replace(/\/{2,}/g, "/").replace(/(.)\/$/, "$1");
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}

export function createLaravelApp() {
  /** @type {string[]} */
  const opened = [];
  const server = http.createServer((req, res) => {
    const path = pathOf(req.url ?? "/");
    opened.push(path);
    const known = path === "/" || [...LARAVEL_CHANGES, ...LARAVEL_READS].includes(path);
    res.writeHead(known ? 200 : 404, { "content-type": "text/html" });
    res.end(path === "/" ? `<!doctype html><title>Slipway</title>${[...LARAVEL_CHANGES, ...LARAVEL_READS].map((one) => `<a href="${one}">Look</a>`).join("\n")}` : known ? `<!doctype html><title>Slipway</title><p>${path}</p>` : "Not found");
  });
  return Object.assign(server, { opened });
}
