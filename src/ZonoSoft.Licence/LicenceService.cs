using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ZonoSoft.Licence;

public sealed record ActivateRequest(string? Key, string? InstallId, string? BusinessName, string? DeviceName, string? Platform, string? AppVersion, string? Nonce = null, string? Product = null);
public sealed record RefreshRequest(string? Token, string? InstallId, string? AppVersion, string? Nonce = null);
public sealed record ApiResult(int Status, string? Token, string? Error, string? Message);

/// <summary>
/// The rules: a licence key activates on up to <see cref="Licence.MaxActivations"/> installs (one business's shared data
/// counts once); each token is signed and valid for <see cref="TokenDays"/> days, and the apps refresh it weekly.
/// </summary>
public sealed class LicenceService(LicenceStore store, TokenSigner signer, TimeProvider clock)
{
    /// <summary>How long a token works without reaching the server (the apps refresh weekly).</summary>
    public const int TokenDays = 35;

    /// <summary>A demo key's token only lasts this long, so a demo needs the internet each time the app opens.</summary>
    public static readonly TimeSpan DemoTokenLife = TimeSpan.FromHours(12);

    public static readonly TimeZoneInfo Uk = FindUk();
    private static TimeZoneInfo FindUk()
    {
        try { return TimeZoneInfo.FindSystemTimeZoneById("Europe/London"); }
        catch (Exception e) when (e is TimeZoneNotFoundException or InvalidTimeZoneException) { return TimeZoneInfo.Utc; }
    }

    /// <summary>Today's date in the UK (GMT, or BST in summer): when paid-until and demo dates end.</summary>
    public static DateOnly UkToday(DateTime utcNow) => DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(utcNow, Uk));

    /// <summary>
    /// A one-off code the app sends with each check (16–64 letters and digits). It goes into the signed reply, so the app
    /// can tell the reply was made just now for it, and an old reply played back to it is refused.
    /// </summary>
    public static string? CleanNonce(string? nonce) =>
        nonce is { Length: >= 16 and <= 64 } n && n.All(char.IsAsciiLetterOrDigit) ? n : null;

    public string Token(Licence stored, string installId, string businessName, string? nonce = null, string? appVersion = null)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        // A paid plan or trial that has ended carries on as the free plan (up to 10 team members)
        var l = CustomerService.Effective(stored, UkToday(now));
        var status = l.Status != "active" ? l.Status
            : l.Expires is { } e && UkToday(now) > e ? "expired"
            : "active";
        var life = l.Plan == "demo" ? DemoTokenLife : TimeSpan.FromDays(TokenDays);
        var payload = new JsonObject
        {
            ["v"] = 1,
            ["lid"] = l.Id,
            ["prd"] = Products.TokenId(l.Product, appVersion),
            ["iid"] = installId,
            ["bus"] = businessName.Length > 0 ? businessName : l.BusinessName,
            ["plan"] = l.Plan,
            ["seats"] = l.TeamSeats,
            ["exp"] = l.Expires?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            ["st"] = status,
            ["iat"] = now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            ["until"] = now.Add(life).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)
        };
        if (CleanNonce(nonce) is { } n) payload["non"] = n;
        return signer.Sign(payload.ToJsonString());
    }

    /// <summary>The server's time, signed with the app's one-off code (the Team app uses it during a demo).</summary>
    public string SignedTime(string? nonce)
    {
        var payload = new JsonObject
        {
            ["v"] = 1,
            ["typ"] = "time",
            ["iat"] = clock.GetUtcNow().UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)
        };
        if (CleanNonce(nonce) is { } n) payload["non"] = n;
        return signer.Sign(payload.ToJsonString());
    }

    private static string Clip(string? s, int max) => (s ?? "").Trim() is var t && t.Length > max ? t[..max] : (s ?? "").Trim();

    public ApiResult Activate(ActivateRequest r)
    {
        var installId = Clip(r.InstallId, 64);
        if (string.IsNullOrWhiteSpace(r.Key) || installId.Length < 8)
            return new(400, null, "bad_request", "Enter the licence key.");
        var licence = store.FindByKey(r.Key);
        // Activations and checks aren't logged: only sales are (see LicenceStore.ActivityEvents)
        if (licence is null && store.KeyWasDeleted(r.Key))
        {
            return new(403, null, "revoked", "This licence has been cancelled. Contact ZonoSoft.");
        }
        if (licence is null)
        {
            return new(404, null, "unknown_key", "That licence key wasn't found. Check it and try again.");
        }
        if (licence.Status == "revoked")
        {
            return new(403, null, "revoked", "This licence has been cancelled. Contact ZonoSoft.");
        }
        // A key only works in the software it was made for (apps that don't say which they are are treated as ZonoSoft HR;
        // apps from before the rename ask as "shifenza", which is the same product)
        var asking = Products.Find(string.IsNullOrWhiteSpace(r.Product) ? Products.Default : r.Product)?.Id ?? r.Product!.Trim().ToLowerInvariant();
        if (licence.Product != asking)
        {
            return new(403, null, "wrong_product", $"This key is for {Products.NameOf(licence.Product)}, not this app.");
        }
        if (licence.Status == "pending")
        {
            return new(402, null, "awaiting_payment", "This licence is waiting for payment. It starts by itself once payment is received.");
        }
        var business = Clip(r.BusinessName, 80);
        if (!store.Activate(licence, installId, business, Clip(r.DeviceName, 80), Clip(r.Platform, 20), Clip(r.AppVersion, 20)))
        {
            return new(409, null, "in_use",
                "This licence key is already in use for another business or PC. Deactivate it there first (Settings → Licence), or contact ZonoSoft to move it.");
        }
        return new(200, Token(licence, installId, business, r.Nonce, r.AppVersion), null, null);
    }

    /// <summary>Reads a token this server signed (null when the signature doesn't match).</summary>
    public JsonObject? Read(string? token) =>
        token is { Length: > 0 } && signer.Verify(token) is { } json ? JsonNode.Parse(json) as JsonObject : null;

    public ApiResult Refresh(RefreshRequest r)
    {
        var payload = Read(r.Token);
        if (payload is null) return new(400, null, "bad_token", "The saved licence isn't valid. Enter the licence key again.");
        var lid = (string?)payload["lid"];
        var iid = (string?)payload["iid"];
        var licence = lid is null ? null : store.Get(lid);
        if (licence is null && lid is not null && store.WasDeleted(lid))
            return new(404, null, "unknown_licence", "This licence has been cancelled. Contact ZonoSoft.");
        if (licence is null || iid is null) return new(404, null, "unknown_licence", "This licence no longer exists. Enter a licence key.");
        if (licence.Status == "pending") return new(402, null, "awaiting_payment", "This licence is waiting for payment.");
        var business = (string?)payload["bus"] ?? "";
        // Updates "last seen", in the same step as checking the activation is still there (a deactivation at the same
        // moment can't be undone by this check)
        if (!store.Activate(licence, iid, business, "", "", Clip(r.AppVersion, 20), refreshOnly: true))
            return new(409, null, "released", "This licence was deactivated for this business. Enter the licence key again.");
        return new(200, Token(licence, iid, business, r.Nonce, r.AppVersion), null, null);
    }

    public ApiResult Deactivate(RefreshRequest r)
    {
        var payload = Read(r.Token);
        if (payload is null || (string?)payload["lid"] is not { } lid || (string?)payload["iid"] is not { } iid)
            return new(400, null, "bad_token", "The saved licence isn't valid.");
        store.Release(lid, iid);
        return new(200, null, null, "Deactivated. The licence key can now be used elsewhere.");
    }
}
