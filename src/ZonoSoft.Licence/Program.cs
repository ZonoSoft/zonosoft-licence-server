using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using ZonoSoft.Licence;

// ZonoSoft licence server: activates and refreshes ZonoSoft HR licences, with an admin page for ZonoSoft.
// Settings (environment): ZONOSOFT_DATA (folder for the database and signing key), ZONOSOFT_ADMIN_KEY_FILE, ZONOSOFT_URLS.
var builder = WebApplication.CreateBuilder(args);
// No request logs (they'd fill the disk and the privacy notice says requests aren't recorded): warnings and errors only,
// plus the server's own messages
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.Logging.AddFilter("ZonoSoft", LogLevel.Information);
builder.Logging.AddFilter("Microsoft.Hosting.Lifetime", LogLevel.Information);
var dataDir = Environment.GetEnvironmentVariable("ZONOSOFT_DATA") ?? Path.Combine(AppContext.BaseDirectory, "data");
var adminKeyFile = Environment.GetEnvironmentVariable("ZONOSOFT_ADMIN_KEY_FILE") ?? Path.Combine(dataDir, "admin.key");
builder.WebHost.UseUrls(Environment.GetEnvironmentVariable("ZONOSOFT_URLS") ?? "http://127.0.0.1:5080");
builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 64 * 1024);

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(_ => new Secrets(Path.Combine(dataDir, "secret.key")));
builder.Services.AddSingleton(sp => new LicenceStore(Path.Combine(dataDir, "licences.db"), sp.GetRequiredService<Secrets>()));
builder.Services.AddSingleton(_ => new TokenSigner(Path.Combine(dataDir, "signing-key.pem")));
builder.Services.AddSingleton<LicenceService>();
builder.Services.AddSingleton(sp => new CustomerStore(Path.Combine(dataDir, "licences.db"), sp.GetRequiredService<Secrets>()));
builder.Services.AddSingleton(sp => new Payments(dataDir, Path.Combine(dataDir, "licences.db"), sp.GetRequiredService<Secrets>(),
    sp.GetRequiredService<LicenceStore>(), sp.GetRequiredService<CustomerStore>()));
builder.Services.AddSingleton<CustomerService>();
builder.Services.AddHostedService<Retention>();
builder.Services.AddSingleton(_ => new Downloads(Path.Combine(dataDir, "downloads")));
builder.Services.AddSingleton(sp => new Vault(Path.Combine(dataDir, "vault"), sp.GetRequiredService<Secrets>()));
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    // Caddy on the same server passes the visitor's address
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.KnownProxies.Add(IPAddress.Loopback);
    o.KnownProxies.Add(IPAddress.IPv6Loopback);
});
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = 429;
    o.AddPolicy("activate", c => RateLimitPartition.GetFixedWindowLimiter(ClientKey.Of(c),
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) }));
    o.AddPolicy("refresh", c => RateLimitPartition.GetFixedWindowLimiter(ClientKey.Of(c),
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 60, Window = TimeSpan.FromMinutes(1) }));
    o.AddPolicy("hello", c => RateLimitPartition.GetFixedWindowLimiter(ClientKey.Of(c),
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 30, Window = TimeSpan.FromMinutes(1) }));
    o.AddPolicy("register", c => RateLimitPartition.GetFixedWindowLimiter(ClientKey.Of(c),
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) }));
    o.AddPolicy("login", c => RateLimitPartition.GetFixedWindowLimiter(ClientKey.Of(c),
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) }));
    o.AddPolicy("admin", c => RateLimitPartition.GetFixedWindowLimiter(ClientKey.Of(c),
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 120, Window = TimeSpan.FromMinutes(1) }));
});

var app = builder.Build();
app.UseForwardedHeaders();
app.UseRateLimiter();
app.Use(async (c, next) =>
{
    c.Response.Headers["X-Content-Type-Options"] = "nosniff";
    c.Response.Headers["Referrer-Policy"] = "no-referrer";
    c.Response.Headers["Cache-Control"] = "no-store";
    await next();
});

// The admin key: made once at install, kept in a root-only file; only its hash is held in memory
if (!File.Exists(adminKeyFile))
{
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(adminKeyFile))!);
    File.WriteAllText(adminKeyFile, "zonosoft-admin-" + TokenSigner.B64(RandomNumberGenerator.GetBytes(24)) + "\n");
    if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(adminKeyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
}
var adminHash = SHA256.HashData(Encoding.UTF8.GetBytes(File.ReadAllText(adminKeyFile).Trim()));
// The admin page and API only answer these addresses, when set (ZONOSOFT_ADMIN_IPS: addresses or ranges such as
// 203.0.113.7, 2001:db8::/48, comma separated); everyone else gets "not found"
var adminAllowed = AdminAllowList.Parse(Environment.GetEnvironmentVariable("ZONOSOFT_ADMIN_IPS"));
bool IsAdmin(HttpContext c)
{
    var header = c.Request.Headers.Authorization.ToString();
    if (!header.StartsWith("Bearer ", StringComparison.Ordinal)) return false;
    return CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(header[7..].Trim())), adminHash);
}
IResult Send(ApiResult r) => r.Status == 200
    ? Results.Json(new { ok = true, token = r.Token, message = r.Message })
    : Results.Json(new { ok = false, error = r.Error, message = r.Message }, statusCode: r.Status);

// ---------- For the apps ----------

app.MapGet("/", (HttpContext c) => c.Request.Host.Host.EndsWith("zonosoft.co.uk", StringComparison.OrdinalIgnoreCase) && !c.Request.Host.Host.StartsWith("licence.", StringComparison.OrdinalIgnoreCase)
    ? Results.Redirect("/portal")
    : Results.Text("ZonoSoft licence server. Customer portal: https://zonosoft.co.uk/portal", "text/plain"));
app.MapGet("/api/v1/health", () => Results.Json(new { ok = true, time = DateTime.UtcNow }));
// The server's time, signed together with the app's one-off code n (nothing is recorded)
app.MapGet("/api/v1/time", (string? n, LicenceService svc) => Results.Json(new { ok = true, token = svc.SignedTime(n) }))
    .RequireRateLimiting("refresh");
// "Check for updates now": asked by ZonoSoft's publishing tools straight after a release, so it goes live at once
// rather than at the next 15-minute check. It only starts the usual check (which installs nothing that ZonoSoft
// hasn't signed), so it's safe for anyone to call; it runs at most once every 30 seconds.
long lastUpdateCheck = 0;
app.MapPost("/api/v1/check-updates", () =>
{
    var now = Environment.TickCount64;
    var last = Interlocked.Read(ref lastUpdateCheck);
    if (last != 0 && now - last < 30_000) return Results.Json(new { ok = true, started = false });
    Interlocked.Exchange(ref lastUpdateCheck, now);
    try { File.WriteAllText(Path.Combine(dataDir, "update-now"), DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)); }
    catch (IOException) { return Results.Json(new { ok = false }, statusCode: 503); }
    return Results.Json(new { ok = true, started = true });
});
app.MapGet("/api/v1/public-key", (TokenSigner s) => Results.Text(s.PublicKeyPem, "text/plain"));
app.MapPost("/api/v1/activate", (ActivateRequest r, LicenceService svc, HttpContext c) => Send(svc.Activate(r))).RequireRateLimiting("activate");
app.MapPost("/api/v1/refresh", (RefreshRequest r, LicenceService svc, HttpContext c) => Send(svc.Refresh(r))).RequireRateLimiting("refresh");
app.MapPost("/api/v1/hello", (HelloRequest r, CustomerService svc) => { var (status, body) = svc.Hello(r); return Results.Json(body, statusCode: status); })
    .RequireRateLimiting("hello");
app.MapPost("/api/v1/register", (RegisterRequest r, CustomerService svc, HttpContext c) => { var (status, body) = svc.Register(r); return Results.Json(body, statusCode: status); })
    .RequireRateLimiting("register");
app.MapPost("/api/v1/deactivate", (RefreshRequest r, LicenceService svc, HttpContext c) => Send(svc.Deactivate(r))).RequireRateLimiting("refresh");

// ---------- Downloads (the website's installers) ----------

app.MapGet("/api/v1/downloads", (Downloads d) => Results.Json(d.Latest().Select(f => new
{
    f.Name, f.Product, f.Platform, f.Version, f.Bytes, f.Sha256, f.UploadedUtc, Url = "/downloads/" + f.Name
})));
// ZonoSoft HR needs a signed-in ZonoSoft account to download; the free ZonoSoft HR Team app (for a business's staff, who
// get the link from their manager) doesn't. Downloads aren't logged.
app.MapGet("/downloads/{name}", (string name, Downloads d, CustomerStore store, HttpContext c) =>
{
    if (!Downloads.ValidName(name) || !File.Exists(d.PathOf(name))) return Results.NotFound();
    var teamApp = Downloads.IsTeamApp(name);
    if (!teamApp && store.SessionAccount(SessionToken(c)) is null)
        return Results.Redirect("/portal?next=" + Uri.EscapeDataString("/software"));
    c.Response.Headers.CacheControl = "private, no-store";
    return Results.File(d.PathOf(name), Downloads.ContentType(name), name, enableRangeProcessing: true);
}).RequireRateLimiting("refresh");

// ---------- App updates ----------
// An app with a licence or demo key (its signed token) asks whether there's a newer version. The answer is signed with
// the licence signing key, so the app knows it came from ZonoSoft; the signed ticket also lets it download that one file
// for an hour (the website's downloads need an account; the apps use this instead). The app checks the file's SHA-256
// against the signed one before installing. Nothing is recorded. "MachineId" is a one-off code the app makes for this
// check; it's only put in the ticket so the app knows the answer was meant for it.
app.MapPost("/api/v1/update", (UpdateRequest r, Downloads d, LicenceStore licences, LicenceService licensing, TokenSigner signer) =>
{
    if (r.MachineId is not { Length: >= 16 and <= 128 } mid)
        return Results.Json(new { ok = false, message = "Missing check code." }, statusCode: 400);
    // ZonoSoft HR asks as "hr" or "hr-team"; apps from before the rename ask as "workforce" or "team"
    var product = r.Product?.ToLowerInvariant() is "team" or "hr-team" ? "hr-team" : "hr";
    // ZonoSoft HR needs its licence or demo key; the free ZonoSoft HR Team app (which has no key of its own) is always answered
    // A licence in use on this business, not cancelled, expired or deactivated, and a token still in date
    var now = DateTime.UtcNow;
    var licensed = licensing.Read(r.Token) is { } t && (string?)t["lid"] is { } lid && (string?)t["iid"] is { } iid
        && DateTime.TryParse((string?)t["until"], CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var until)
        && until > now
        && licences.Get(lid) is { Status: "active" } l && (l.Expires is not { } ends || LicenceService.UkToday(now) <= ends)
        && licences.IsActive(lid, iid);
    if (!licensed && product != "hr-team")
        return Results.Json(new { ok = false, message = "Updates need a licence or demo key." }, statusCode: 403);
    var platform = (r.Platform ?? "").ToLowerInvariant();
    var ext = platform switch { "windows" => ".exe", "android" => ".apk", _ => null };
    if (ext is null || !Version.TryParse(r.AppVersion, out var current)) return Results.Json(new { ok = true, update = false });
    var latest = d.All()
        .Where(f => f.Product == product && f.Platform.Equals(platform, StringComparison.OrdinalIgnoreCase)
                    && f.Name.EndsWith(ext, StringComparison.OrdinalIgnoreCase) && f.Sha256.Length == 64
                    // Only builds with ZonoSoft's release signature (the apps check it themselves before installing)
                    && f.Signature.Length > 0)
        .OrderByDescending(f => Version.Parse(f.Version)).FirstOrDefault();
    if (latest is null || Version.Parse(latest.Version) <= current) return Results.Json(new { ok = true, update = false });
    var ticket = signer.Sign(System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object>
    {
        ["typ"] = "update", ["name"] = latest.Name, ["ver"] = latest.Version, ["sha"] = latest.Sha256, ["bytes"] = latest.Bytes,
        ["mid"] = mid, ["exp"] = DateTime.UtcNow.AddHours(1).ToString("O", System.Globalization.CultureInfo.InvariantCulture)
    }));
    return Results.Json(new { ok = true, update = true, version = latest.Version, name = latest.Name, bytes = latest.Bytes, sha256 = latest.Sha256, ticket,
                              releaseSignature = latest.Signature });
}).RequireRateLimiting("hello");

app.MapGet("/api/v1/update/file", (string t, Downloads d, TokenSigner signer, HttpContext c) =>
{
    if (signer.Verify(t) is not { } json) return Results.StatusCode(403);
    using var doc = System.Text.Json.JsonDocument.Parse(json);
    var p = doc.RootElement;
    string S(string k) => p.TryGetProperty(k, out var v) && v.ValueKind == System.Text.Json.JsonValueKind.String ? v.GetString() ?? "" : "";
    if (S("typ") != "update" || !DateTime.TryParse(S("exp"), System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.RoundtripKind, out var exp) || exp < DateTime.UtcNow)
        return Results.StatusCode(403);
    var name = S("name");
    if (!Downloads.ValidName(name) || !File.Exists(d.PathOf(name))) return Results.NotFound();
    c.Response.Headers.CacheControl = "private, no-store";
    return Results.File(d.PathOf(name), Downloads.ContentType(name), name, enableRangeProcessing: true);
}).RequireRateLimiting("refresh");

// The server's import key: builds are encrypted to it before they're published (see deploy/import-downloads.sh)
app.MapGet("/api/v1/import-key", () =>
{
    var path = Path.Combine(dataDir, "import-public.pem");
    return File.Exists(path) ? Results.Text(File.ReadAllText(path), "text/plain") : Results.NotFound();
});

// Is someone signed in (for the website's download page)
app.MapGet("/api/portal/session", (CustomerStore store, HttpContext c) =>
    Results.Json(new { signedIn = store.SessionAccount(SessionToken(c)) is not null }));

// ---------- Customer portal ----------

string Page(string name)
{
    using var stream = typeof(LicenceStore).Assembly.GetManifestResourceStream(name)!;
    using var reader = new StreamReader(stream);
    return reader.ReadToEnd();
}
string CookieName(HttpContext c) => c.Request.IsHttps ? "__Host-zonosoft-portal" : "zonosoft-portal";
string? SessionToken(HttpContext c) => c.Request.Cookies[CookieName(c)];

app.MapGet("/portal", (HttpContext c) =>
{
    c.Response.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'";
    return Results.Content(Page("portal.html"), "text/html; charset=utf-8");
});

var portal = app.MapGroup("/api/portal");
portal.MapPost("/login", async (LoginRequest r, CustomerService svc, CustomerStore store, HttpContext c) =>
{
    var (accountId, problem) = await svc.LoginAsync(r, ClientKey.Of(c));
    if (accountId is null) return Results.Json(new { ok = false, message = problem }, statusCode: 401);
    c.Response.Cookies.Append(CookieName(c), store.StartSession(accountId), new CookieOptions
    {
        HttpOnly = true, Secure = c.Request.IsHttps, SameSite = SameSiteMode.Strict, Path = "/", MaxAge = TimeSpan.FromHours(12)
    });
    return Results.Json(new { ok = true });
}).RequireRateLimiting("login");

portal.MapPost("/register", (WebRegisterRequest r, CustomerService svc, CustomerStore store, HttpContext c) =>
{
    var (status, body, accountId) = svc.WebRegister(r);
    if (accountId is not null)
        c.Response.Cookies.Append(CookieName(c), store.StartSession(accountId), new CookieOptions
        {
            HttpOnly = true, Secure = c.Request.IsHttps, SameSite = SameSiteMode.Strict, Path = "/", MaxAge = TimeSpan.FromHours(12)
        });
    return Results.Json(body, statusCode: status);
}).RequireRateLimiting("register");

portal.MapPost("/logout", (CustomerStore store, HttpContext c) =>
{
    store.EndSession(SessionToken(c));
    c.Response.Cookies.Delete(CookieName(c), new CookieOptions { Path = "/", Secure = c.Request.IsHttps });
    return Results.Json(new { ok = true });
});

// Everything below needs a signed-in customer
var mine = portal.MapGroup("").RequireRateLimiting("admin");
mine.AddEndpointFilter(async (ctx, next) =>
{
    var c = ctx.HttpContext;
    if (c.Request.Path.Value is "/api/portal/login" or "/api/portal/logout") return await next(ctx);
    var id = c.RequestServices.GetRequiredService<CustomerStore>().SessionAccount(SessionToken(c));
    if (id is null) return Results.Json(new { ok = false, message = "Please sign in." }, statusCode: 401);
    c.Items["account"] = id;
    return await next(ctx);
});
mine.MapGet("/me", (CustomerService svc, HttpContext c) => Results.Json(svc.Me((string)c.Items["account"]!)));
mine.MapPost("/details", (DetailsRequest r, CustomerService svc, HttpContext c) =>
    svc.UpdateDetails((string)c.Items["account"]!, r) is { } problem
        ? Results.Json(new { ok = false, message = problem }, statusCode: 400)
        : Results.Json(new { ok = true, message = "Details saved." }));
mine.MapPost("/password", async (PasswordRequest r, CustomerService svc, CustomerStore store, HttpContext c) =>
{
    var id = (string)c.Items["account"]!;
    if (await svc.ChangePasswordAsync(id, r) is { } problem) return Results.Json(new { ok = false, message = problem }, statusCode: 400);
    c.Response.Cookies.Append(CookieName(c), store.StartSession(id), new CookieOptions
    {
        HttpOnly = true, Secure = c.Request.IsHttps, SameSite = SameSiteMode.Strict, Path = "/", MaxAge = TimeSpan.FromHours(12)
    });
    return Results.Json(new { ok = true, message = "Password changed." });
});

// Paying online (Stripe's checkout page: card, PayPal, Apple Pay / Google Pay as turned on in Stripe)
mine.MapPost("/checkout", async (BuyRequest r, CustomerService svc, CustomerStore store, Payments pay, LicenceStore log, HttpContext c) =>
{
    var id = (string)c.Items["account"]!;
    if (r.ForBusiness != true)
        return Results.Json(new { ok = false, message = "Please confirm you're buying for your business and agree to the terms." }, statusCode: 400);
    var (licence, problem) = svc.LicenceToPay(id, r);
    if (licence is null) return Results.Json(new { ok = false, message = problem }, statusCode: 400);
    log.Log(licence.Id, "terms accepted", $"business purchase · terms of {Terms.Version} · account {id}");
    var (url, payProblem) = await pay.CheckoutAsync(licence, store.GetAccount(id)!, c.RequestAborted);
    return url is null ? Results.Json(new { ok = false, message = payProblem }, statusCode: 400) : Results.Json(new { ok = true, url });
});
// A 30-day free trial, started by the business itself (once per account and email address)
mine.MapPost("/trial", (BuyRequest r, CustomerService svc, HttpContext c) =>
{
    if (r.ForBusiness != true)
        return Results.Json(new { ok = false, message = "Please confirm you're trying it for your business and agree to the terms." }, statusCode: 400);
    var (key, problem) = svc.StartTrial((string)c.Items["account"]!);
    return key is null ? Results.Json(new { ok = false, message = problem }, statusCode: 400) : Results.Json(new { ok = true, key });
});
// The free plan (up to 10 team members, for good), taken by the business itself (once per account)
mine.MapPost("/free", (BuyRequest r, CustomerService svc, HttpContext c) =>
{
    if (r.ForBusiness != true)
        return Results.Json(new { ok = false, message = "Please confirm it's for your business and agree to the terms." }, statusCode: 400);
    var (key, problem) = svc.StartFree((string)c.Items["account"]!);
    return key is null ? Results.Json(new { ok = false, message = problem }, statusCode: 400) : Results.Json(new { ok = true, key });
});
mine.MapPost("/billing", async (Payments pay, HttpContext c) =>
{
    var (url, problem) = await pay.BillingPortalAsync((string)c.Items["account"]!, c.RequestAborted);
    return url is null ? Results.Json(new { ok = false, message = problem }, statusCode: 400) : Results.Json(new { ok = true, url });
});

// The customer's subscriptions: see them as Stripe has them now, and change them
mine.MapGet("/subscriptions", async (Payments pay, HttpContext c) =>
{
    var (items, problem) = await pay.SubscriptionsAsync((string)c.Items["account"]!, c.RequestAborted);
    return Results.Json(new { ok = problem is null, message = problem, items });
});
mine.MapPost("/subscriptions/{licenceId}/{action}", async (string licenceId, string action, SubscriptionChange? r, Payments pay, HttpContext c) =>
{
    if (action is not ("seats" or "plan" or "pause" or "resume" or "cancel" or "keep" or "undo-switch")) return Results.NotFound();
    var (ok, message) = await pay.ChangeAsync((string)c.Items["account"]!, licenceId, action, r?.TeamSeats, r?.Plan, r?.Months, c.RequestAborted);
    return Results.Json(new { ok, message }, statusCode: ok ? 200 : 400);
});

// Stripe tells us about payments (signed; see Payments.SignatureValid)
app.MapPost("/api/stripe/webhook", async (HttpContext c, Payments pay) =>
{
    using var reader = new StreamReader(c.Request.Body);
    var body = await reader.ReadToEndAsync(c.RequestAborted);
    if (body.Length > 512 * 1024) return Results.StatusCode(413);
    return Results.StatusCode(await pay.HandleWebhookAsync(body, c.Request.Headers["Stripe-Signature"].ToString(), c.RequestAborted));
});

// ---------- Admin (ZonoSoft only) ----------

app.MapGet("/admin", (HttpContext c) =>
{
    if (!adminAllowed.Allows(c.Connection.RemoteIpAddress)) return Results.NotFound();
    c.Response.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'";
    c.Response.Headers["X-Frame-Options"] = "DENY";
    return Results.Content(Page("admin.html"), "text/html; charset=utf-8");
});

var admin = app.MapGroup("/api/admin").RequireRateLimiting("admin");
admin.AddEndpointFilter(async (ctx, next) =>
{
    if (!adminAllowed.Allows(ctx.HttpContext.Connection.RemoteIpAddress)) return Results.NotFound();
    if (IsAdmin(ctx.HttpContext)) return await next(ctx);
    ctx.HttpContext.RequestServices.GetRequiredService<LicenceStore>().Log(null, "admin-denied", ctx.HttpContext.Request.Path);
    await Task.Delay(500);
    return Results.Json(new { ok = false, message = "Admin key needed." }, statusCode: 401);
});

object Describe(LicenceStore s, Licence l) => new
{
    Account = l.AccountId is { } aid && app.Services.GetRequiredService<CustomerStore>().GetAccount(aid) is { } a
        ? new { a.Id, a.Username, a.ContactName, a.Email, Phone = a.PhoneCountry + " " + a.Phone, a.BusinessName } : null,
    l.Id, l.KeyHint, l.BusinessName, l.Email, l.Plan, l.TeamSeats, l.Product, ProductName = Products.NameOf(l.Product),
    Expires = l.Expires?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), l.MaxActivations, l.Status, l.Notes, l.CreatedUtc,
    Activations = s.Activations(l.Id).Select(a => new { a.Id, a.InstallId, a.BusinessName, a.DeviceName, a.Platform, a.AppVersion, a.FirstSeenUtc, a.LastSeenUtc, a.Released })
};

// A page of 100 at a time (names and emails are encrypted, so finding one is done here rather than in the database)
admin.MapGet("/licences", (LicenceStore s, int? page, string? search) =>
{
    const int size = 100;
    var q = (search ?? "").Trim();
    var all = s.All().Where(l => q.Length == 0 || l.BusinessName.Contains(q, StringComparison.OrdinalIgnoreCase)
                                 || l.Email.Contains(q, StringComparison.OrdinalIgnoreCase) || l.Id.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();
    var p = Math.Max(0, page ?? 0);
    return Results.Json(new { items = all.Skip(p * size).Take(size).Select(l => Describe(s, l)), total = all.Count, page = p, size });
});
// The activity log, filtered and a page at a time (?what=&from=YYYY-MM-DD&to=YYYY-MM-DD&search=&page=)
admin.MapGet("/events", (LicenceStore s, string? what, string? from, string? to, string? search, int? page) =>
{
    DateOnly? Day(string? v) => DateOnly.TryParseExact(v, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;
    const int size = 50;
    var (items, total) = s.FindEvents(what, Day(from), Day(to), search is { Length: > 100 } ? search[..100] : search, Math.Clamp(page ?? 0, 0, 100_000), size);
    return Results.Json(new { items = items.Select(e => new { e.At, e.LicenceId, e.What, e.Detail }), total, page = page ?? 0, size });
});
admin.MapGet("/events/kinds", (LicenceStore s) => Results.Json(s.EventKinds()));

admin.MapGet("/products", () => Results.Json(Products.All));

admin.MapPost("/licences", (NewLicence n, LicenceStore s, HttpContext c) =>
{
    if (string.IsNullOrWhiteSpace(n.BusinessName)) return Results.Json(new { ok = false, message = "Enter the business name." }, statusCode: 400);
    if (Products.Find(n.Product ?? Products.Default) is not { } product) return Results.Json(new { ok = false, message = "Choose the software the key is for." }, statusCode: 400);
    DateOnly? expires = DateOnly.TryParse(n.Expires, CultureInfo.InvariantCulture, out var d) ? d : null;
    // A demo key works up to and including its last day (UK time); 14 days unless another date is chosen
    if (n.Plan == "demo") expires ??= LicenceService.UkToday(DateTime.UtcNow).AddDays(13);
    var (licence, key) = s.Create(n.BusinessName, n.Email ?? "", n.Plan ?? "monthly", Math.Clamp(n.TeamSeats ?? 5, 1, 10000), expires,
        Math.Clamp(n.MaxActivations ?? 1, 1, 50), n.Notes ?? "", secrets: c.RequestServices.GetRequiredService<Secrets>(), product: product.Id);
    s.Log(licence.Id, "created", $"{product.Name} · {licence.BusinessName} · {licence.Plan} · {licence.TeamSeats} team members");
    return Results.Json(new { ok = true, key, licence = Describe(s, licence) });
});

admin.MapPost("/licences/{id}", (string id, LicenceChange ch, LicenceStore s, HttpContext c) =>
{
    if (s.Get(id) is null) return Results.NotFound();
    DateOnly? expires = DateOnly.TryParse(ch.Expires, CultureInfo.InvariantCulture, out var d) ? d : null;
    var status = ch.Status is "active" or "revoked" or "pending" ? ch.Status : null;
    s.Update(id, ch.BusinessName, ch.Email, ch.Plan, ch.TeamSeats is { } t ? Math.Clamp(t, 1, 10000) : null, expires, ch.Expires == "",
        ch.MaxActivations is { } m ? Math.Clamp(m, 1, 50) : null, status, ch.Notes, ch.Product);
    // Which fields changed, never their values (names, emails and notes are personal data)
    var fields = new[] { ("business name", ch.BusinessName), ("email", ch.Email), ("plan", ch.Plan), ("team members", ch.TeamSeats?.ToString()),
            ("expiry", ch.Expires), ("devices", ch.MaxActivations?.ToString()), ("status", ch.Status), ("notes", ch.Notes), ("product", ch.Product) }
        .Where(f => f.Item2 is not null).Select(f => f.Item1);
    s.Log(id, "changed", string.Join(", ", fields));
    return Results.Json(new { ok = true, licence = Describe(s, s.Get(id)!) });
});

// Shows a licence's key again (kept encrypted; licences made before keys were stored need a new key instead)
admin.MapGet("/licences/{id}/key", (string id, LicenceStore s, HttpContext c) =>
{
    if (s.Get(id) is null) return Results.NotFound();
    var key = s.KeyOf(id, c.RequestServices.GetRequiredService<Secrets>());
    if (key is null) return Results.Json(new { ok = false, message = "This licence was made before keys were kept, so its key can't be shown. Use New key to give the customer a fresh one." }, statusCode: 404);
    return Results.Json(new { ok = true, key });
});

admin.MapPost("/licences/{id}/new-key", (string id, LicenceStore s, HttpContext c) =>
{
    if (s.Get(id) is null) return Results.NotFound();
    var key = s.NewKeyFor(id, c.RequestServices.GetRequiredService<Secrets>());
    s.Log(id, "new key", "");
    return Results.Json(new { ok = true, key });
});

// Deletes a cancelled licence for good (its key can never be used again)
admin.MapPost("/licences/{id}/delete", (string id, LicenceStore s) =>
{
    if (s.Get(id) is not { } l) return Results.NotFound();
    if (l.Status != "revoked") return Results.Json(new { ok = false, message = "Cancel the licence first; only cancelled licences can be deleted." }, statusCode: 409);
    if (!s.DeleteCancelled(id)) return Results.Json(new { ok = false, message = "It couldn't be deleted." }, statusCode: 409);
    s.Log(null, "licence deleted", "A cancelled licence was deleted; its key can't be used again.");
    return Results.Json(new { ok = true });
});
admin.MapPost("/activations/{id:long}/release", (long id, LicenceStore s, HttpContext c) =>
{
    s.ReleaseById(id);
    return Results.Json(new { ok = true });
});

admin.MapGet("/payments", (Payments pay) => Results.Json(pay.Status()));
admin.MapPost("/payments", async (StripeKeyRequest r, Payments pay, LicenceStore s, HttpContext c) =>
{
    var problem = await pay.ConnectAsync(r.SecretKey, c.RequestAborted);
    s.Log(null, problem is null ? "stripe connected" : "stripe connect failed", problem ?? "");
    return problem is null ? Results.Json(new { ok = true, status = pay.Status() }) : Results.Json(new { ok = false, message = problem, status = pay.Status() }, statusCode: 400);
});
admin.MapPost("/payments/disconnect", async (Payments pay, LicenceStore s, HttpContext c) =>
{
    await pay.DisconnectAsync(c.RequestAborted);
    s.Log(null, "stripe disconnected", "");
    return Results.Json(new { ok = true });
});

admin.MapGet("/downloads", (Downloads d) => Results.Json(d.All()));
admin.MapPost("/downloads", async (HttpContext c, Downloads d, LicenceStore s) =>
{
    var name = c.Request.Query["name"].ToString();
    if (!Downloads.ValidName(name))
        return Results.Json(new { ok = false, message = "Use the build's own file name, e.g. ZonoSoftHR-v0.39.0-Windows-Setup.exe or ZonoSoftHRTeam-v0.39.0-Android.apk." }, statusCode: 400);
    try
    {
        var saved = await d.SaveAsync(name, c.Request.Body, c.RequestAborted);
        s.Log(null, "download uploaded", $"{name} ({saved.Bytes / 1048576.0:0.0} MB)");
        return Results.Json(new { ok = true, file = saved });
    }
    catch (InvalidDataException e)
    {
        return Results.Json(new { ok = false, message = e.Message }, statusCode: 400);
    }
}).WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(Downloads.MaxBytes));
admin.MapPost("/downloads/{name}/delete", (string name, Downloads d, LicenceStore s, HttpContext c) =>
{
    if (!d.Delete(name)) return Results.NotFound();
    s.Log(null, "download deleted", name);
    return Results.Json(new { ok = true });
});

// Private backups (admin key only; encrypted on disk; never on the website)
// ZonoSoft's own ZonoSoft HR Server on this machine (deploy/install-hr-server.sh): its address, version and, until
// it's set up, its one-time setup token (copied by the installer to a file only root and this service can read)
admin.MapGet("/hr-server", () =>
{
    var etc = Path.GetDirectoryName(Path.GetFullPath(adminKeyFile))!;
    string? Read(string name)
    {
        var f = Path.Combine(etc, name);
        try { return File.Exists(f) ? File.ReadAllText(f).Trim() : null; } catch (IOException) { return null; } catch (UnauthorizedAccessException) { return null; }
    }
    var status = Read("hr-server.txt");
    var lines = (status ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
        .Select(l => l.Split('=', 2)).Where(p => p.Length == 2).ToDictionary(p => p[0], p => p[1]);
    var admins = (lines.GetValueOrDefault("admins") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    var temp = (Read("hr-admin-temp") ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
        .Select(l => l.Split('=', 2)).Where(p => p.Length == 2).ToDictionary(p => p[0], p => p[1]);
    return Results.Json(new
    {
        installed = status is not null,
        admins,
        temporary = temp.ContainsKey("password")
            ? new { username = temp.GetValueOrDefault("username"), password = temp.GetValueOrDefault("password"), until = temp.GetValueOrDefault("until") }
            : null,
        resetPending = File.Exists(Path.Combine(dataDir, "hr-reset-request")),
        address = lines.GetValueOrDefault("address"),
        version = lines.GetValueOrDefault("version"),
        running = lines.GetValueOrDefault("running") == "yes",
        checkedUtc = lines.GetValueOrDefault("checked"),
        setupToken = Read("hr-setup-token")
    });
});

// Asks this machine's root-run updater (deploy/install-hr-server.sh) to give a ZonoSoft HR Server admin a temporary
// password; the result appears on the admin page within a few seconds. This service never touches the HR server.
admin.MapPost("/hr-server/reset", (HrAdminReset r, LicenceStore s) =>
{
    var name = (r.Username ?? "").Trim();
    if (name.Length is < 3 or > 40 || !name.All(ch => char.IsLetterOrDigit(ch) || ch is '.' or '-' or '_'))
        return Results.Json(new { ok = false, message = "That isn't a server admin's username." }, statusCode: 400);
    File.WriteAllText(Path.Combine(dataDir, "hr-reset-request"), name);
    File.WriteAllText(Path.Combine(dataDir, "update-now"), DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture));
    s.Log(null, "hr server admin reset", name);
    return Results.Json(new { ok = true });
});

admin.MapGet("/vault", (Vault v) => Results.Json(v.All()));
admin.MapPost("/vault", async (HttpContext c, Vault v, LicenceStore s) =>
{
    var name = c.Request.Query["name"].ToString();
    if (!Vault.ValidName(name)) return Results.Json(new { ok = false, message = "Use a plain file name (letters, numbers, dots, dashes)." }, statusCode: 400);
    try
    {
        var saved = await v.SaveAsync(name, c.Request.Body, c.RequestAborted);
        s.Log(null, "vault saved", name);
        return Results.Json(new { ok = true, file = saved });
    }
    catch (InvalidDataException e) { return Results.Json(new { ok = false, message = e.Message }, statusCode: 400); }
}).WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(Vault.MaxBytes + 1024));
admin.MapGet("/vault/{name}", (string name, Vault v, LicenceStore s) =>
{
    if (!Vault.ValidName(name)) return Results.NotFound();
    var bytes = v.Read(name);
    if (bytes is null) return Results.NotFound();
    s.Log(null, "vault downloaded", name);
    return Results.File(bytes, "application/octet-stream", name);
});
admin.MapPost("/vault/{name}/delete", (string name, Vault v, LicenceStore s) =>
{
    if (!Vault.ValidName(name) || !v.Delete(name)) return Results.NotFound();
    s.Log(null, "vault deleted", name);
    return Results.Json(new { ok = true });
});

admin.MapGet("/backup", (LicenceStore s) =>
{
    var path = Path.Combine(Path.GetTempPath(), $"zonosoft-licences-{DateTime.UtcNow:yyyyMMdd-HHmmss}.db");
    s.BackupTo(path);
    var bytes = File.ReadAllBytes(path);
    File.Delete(path);
    return Results.File(bytes, "application/octet-stream", Path.GetFileName(path));
});

app.Run();

public sealed record HrAdminReset(string? Username);
public sealed record NewLicence(string BusinessName, string? Email, string? Plan, int? TeamSeats, string? Expires, int? MaxActivations, string? Notes, string? Product = null);
public sealed record SubscriptionChange(int? TeamSeats, string? Plan, int? Months);
public sealed record LicenceChange(string? BusinessName, string? Email, string? Plan, int? TeamSeats, string? Expires, int? MaxActivations, string? Status, string? Notes, string? Product = null);

public partial class Program;

public sealed record UpdateRequest(string? MachineId, string? Product, string? Platform, string? AppVersion, string? Token = null);

/// <summary>The rate limits' key for a visitor: their address, or for IPv6 their /64 (one home or phone network has a whole /64).</summary>
internal static class ClientKey
{
    public static string Of(HttpContext c) => Of(c.Connection.RemoteIpAddress);

    public static string Of(IPAddress? ip)
    {
        if (ip is null) return "?";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return ip.ToString();
        var b = ip.GetAddressBytes();
        Array.Clear(b, 8, 8);
        return new IPAddress(b) + "/64";
    }
}

/// <summary>Addresses allowed to use the admin page (none set: everyone, with the admin key).</summary>
internal sealed class AdminAllowList(List<(IPAddress Network, int Bits)> ranges)
{
    public static AdminAllowList Parse(string? text) => new((text ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
        .Select(part => part.Split('/') is [var a, var n] && IPAddress.TryParse(a, out var ip) && int.TryParse(n, out var bits) ? (ip, bits)
            : IPAddress.TryParse(part, out var single) ? (single, single.GetAddressBytes().Length * 8) : (IPAddress.None, -1))
        .Where(r => r.Item2 >= 0).ToList());

    public bool Allows(IPAddress? ip)
    {
        if (ranges.Count == 0) return true;
        if (ip is null) return false;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var b = ip.GetAddressBytes();
        foreach (var (net, bits) in ranges)
        {
            var nb = net.GetAddressBytes();
            if (nb.Length != b.Length) continue;
            var full = bits / 8;
            if (!b.AsSpan(0, full).SequenceEqual(nb.AsSpan(0, full))) continue;
            var rest = bits % 8;
            if (rest == 0 || (b[full] >> (8 - rest)) == (nb[full] >> (8 - rest))) return true;
        }
        return false;
    }
}
