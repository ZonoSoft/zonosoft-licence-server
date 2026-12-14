using System.Globalization;
using System.Net.Mail;

namespace ZonoSoft.Licence;

public sealed record HelloRequest(string? MachineId, string? Product, string? Platform, string? AppVersion, string? InstallId, string? BusinessName, string? DeviceName, string? Nonce = null);

public sealed record RegisterRequest(
    string? MachineId, string? InstallId, string? Product, string? Platform, string? AppVersion, string? DeviceName,
    string? BusinessName, string? ContactName, string? Email, string? PhoneCountry, string? Phone, string? Username, string? Password,
    string? Plan, int? TeamSeats);

public sealed record LoginRequest(string? Username, string? Password);
public sealed record WebRegisterRequest(string? BusinessName, string? ContactName, string? Email, string? PhoneCountry, string? Phone,
    string? Username, string? Password, bool? AcceptTerms);
public sealed record DetailsRequest(string? BusinessName, string? ContactName, string? Email, string? PhoneCountry, string? Phone);
public sealed record PasswordRequest(string? Current, string? New);
public sealed record BuyRequest(string? LicenceId, string? Plan, int? TeamSeats, bool? ForBusiness);

/// <summary>The terms customers agree to (the date on zonosoft.co.uk/terms).</summary>
public static class Terms
{
    public const string Version = "14 December 2026";
}
public sealed record StripeKeyRequest(string? SecretKey);

/// <summary>
/// Registering for a licence from the app, picking up a licence once it's paid, and the customer portal. There's no free
/// trial (and nothing is kept about devices that haven't got a licence): people ask for a demo key instead.
/// </summary>
public sealed class CustomerService(CustomerStore customers, LicenceStore licences, LicenceService licensing, Secrets secrets, Payments payments)
{
    /// <summary>Every business gets this many team members free, for good (from 14 December 2026).</summary>
    public const int FreeTeamMembers = 10;

    /// <summary>The fewest team members a paid plan can be for (up to <see cref="FreeTeamMembers"/> is free).</summary>
    public const int MinPaidTeamMembers = FreeTeamMembers + 1;

    /// <summary>Older code's name for the fewest team members a licence is made for.</summary>
    public const int IncludedTeamMembers = 1;

    /// <summary>Team members after the first 50 cost less (£1.50 a month or £15 a year each, from 2 December 2026).</summary>
    public const int VolumeFrom = 50;
    public const int TrialDays = 30;
    public const int TrialTeamMembers = 50;

    /// <summary>
    /// The price: the first 10 team members are free; then £2 a month (£20 a year) each up to 50, then £1.50 (£15) each.
    /// There's no base fee.
    /// </summary>
    public static decimal Price(string plan, int seats)
    {
        var extra = Math.Max(0, seats - FreeTeamMembers);
        var standard = Math.Min(extra, VolumeFrom - FreeTeamMembers);
        var volume = extra - standard;
        return plan switch
        {
            "yearly" => 20m * standard + 15m * volume,
            "monthly" => 2m * standard + 1.5m * volume,
            _ => 0m
        };
    }

    /// <summary>
    /// What a licence gives today. A paid plan or a trial whose date has passed (cancelled, paused or not renewed)
    /// carries on as the free plan, with up to 10 team members, instead of becoming read-only.
    /// </summary>
    public static Licence Effective(Licence l, DateOnly today) =>
        l.Status == "active" && l.Plan is "monthly" or "yearly" or "demo" && l.Expires is { } e && today > e
            ? l with { Plan = "free", TeamSeats = FreeTeamMembers, Expires = null }
            : l.Plan == "free" ? l with { TeamSeats = Math.Max(l.TeamSeats, FreeTeamMembers), Expires = null }
            : l;

    /// <summary>True when a paid plan or trial has ended and the licence carries on as the free plan.</summary>
    public static bool Lapsed(Licence l, DateOnly today) => l.Plan != "free" && Effective(l, today).Plan == "free";

    /// <summary>
    /// The free plan, taken by the business itself in the portal: a key for up to 10 team members that never ends.
    /// One per account (an account that already has a licence or trial carries on with that).
    /// </summary>
    public (string? Key, string? Problem) StartFree(string accountId)
    {
        var account = customers.GetAccount(accountId)!;
        if (licences.ForAccount(accountId).Any(l => l.Status != "revoked"))
            return (null, "Your account already has a licence. Its key is shown below.");
        var (licence, key) = licences.Create(account.BusinessName, "", "free", FreeTeamMembers, null, 1, "Free plan (portal)",
            accountId: accountId, secrets: secrets);
        licences.Log(licence.Id, "free plan", $"{FreeTeamMembers} team members · account {accountId} · terms of {Terms.Version}");
        return (key, null);
    }

    /// <summary>
    /// A 30-day free trial with up to 50 team members, started by the business itself in the portal. One per account and
    /// per email address. An account on the free plan tries it on the same key, which goes back to the free plan after.
    /// </summary>
    public (string? Key, string? Problem) StartTrial(string accountId)
    {
        var account = customers.GetAccount(accountId)!;
        var mine = licences.ForAccount(accountId).Where(l => l.Status != "revoked").ToList();
        var free = mine.Count == 1 && mine[0].Plan == "free" ? mine[0] : null;
        if (mine.Count > 0 && free is null)
            return (null, "Your account already has a licence or has had a trial, so a free trial isn't available. Choose a plan below instead.");
        var email = account.Email.Trim();
        if (email.Length > 0 && licences.All().Any(l => l.Plan == "demo" && l.AccountId is { } other && other != accountId
                && customers.GetAccount(other) is { } o && string.Equals(o.Email.Trim(), email, StringComparison.OrdinalIgnoreCase)))
            return (null, "A free trial has already been used with this email address. Choose a plan below, or email ZonoSoft@outlook.com.");
        var last = LicenceService.UkToday(DateTime.UtcNow).AddDays(TrialDays - 1);
        if (free is not null)
        {
            licences.Update(free.Id, null, null, "demo", TrialTeamMembers, last, false, null, null, null);
            licences.Log(free.Id, "trial started", $"{TrialDays} days to {last:yyyy-MM-dd} on the free plan's key · account {accountId} · terms of {Terms.Version}");
            return (licences.KeyOf(free.Id, secrets), null);
        }
        var (licence, key) = licences.Create(account.BusinessName, "", "demo", TrialTeamMembers, last, 1, $"{TrialDays}-day free trial (portal)",
            accountId: accountId, secrets: secrets);
        licences.Log(licence.Id, "trial started", $"{TrialDays} days to {last:yyyy-MM-dd} · account {accountId} · terms of {Terms.Version}");
        return (key, null);
    }

    private static string Clip(string? s, int max) => (s ?? "").Trim() is var t && t.Length > max ? t[..max] : (s ?? "").Trim();

    /// <summary>
    /// A business that registered from the app asks whether its licence has been paid for, and gets it once it has.
    /// Nothing is recorded about the device (older apps also send a device code; it's ignored).
    /// </summary>
    public (int Status, object Body) Hello(HelloRequest r)
    {
        var installId = Clip(r.InstallId, 64);
        // Only the business the licence was registered (or activated) for; a deactivated business stays deactivated
        var licence = installId.Length >= 8 ? licences.ForInstall(installId) : null;
        if (licence is null) return (200, new { ok = true });
        var business = Clip(r.BusinessName, 80);
        string? token = null;
        // The first token after paying, once only. The business id alone is not enough to get another token, rename
        // the business or take over its activation: an activated copy uses its token to refresh.
        // (If that reply is lost, the licence key from the portal activates the app instead.)
        if (licence.Status == "active" && licences.TakeFirstToken(licence.Id, installId))
            token = licensing.Token(licence, installId, business, r.Nonce, r.AppVersion);
        var account = licence.AccountId is { } id ? customers.GetAccount(id) : null;
        return (200, new { ok = true, registered = account is not null, username = account?.Username, licenceStatus = licence.Status, token });
    }

    private static string? CheckDetails(string business, string contact, string email, string dial, string phone)
    {
        // Only what's needed to run an account: the business, an email to reach it, and (optionally) a name.
        // Phone numbers are no longer asked for or kept (data minimisation); older apps may still send one.
        if (business.Length < 2) return "Enter the business name.";
        if (!MailAddress.TryCreate(email, out var mail) || !mail.Host.Contains('.', StringComparison.Ordinal)) return "Enter a valid email address.";
        return null;
    }

    private static string? CheckPassword(string username, string password)
    {
        if (password.Length < 10) return "The password needs at least 10 characters.";
        if (password.Length > 200) return "The password is too long.";
        if (string.Equals(password, username, StringComparison.OrdinalIgnoreCase)) return "The password can't be the same as the username.";
        return null;
    }

    /// <summary>From the app: makes the customer's portal account and their licence (waiting for payment) for this business.</summary>
    // Sign-ups are rare: one at a time, so two at the same moment can't make two accounts with one username or two
    // licences for one business
    private static readonly object Registering = new();

    public (int Status, object Body) Register(RegisterRequest r)
    {
        lock (Registering) return RegisterOne(r);
    }

    private (int Status, object Body) RegisterOne(RegisterRequest r)
    {
        var installId = Clip(r.InstallId, 64);
        if (installId.Length < 8) return (400, new { ok = false, error = "bad_request", message = "Missing business id." });
        var business = Clip(r.BusinessName, 80);
        var contact = Clip(r.ContactName, 80);
        var email = Clip(r.Email, 120);
        var dial = Clip(r.PhoneCountry, 10);
        var phone = Clip(r.Phone, 30);
        var username = Clip(r.Username, 120);
        var password = r.Password ?? "";
        var seats = Math.Clamp(r.TeamSeats ?? FreeTeamMembers, 1, 10000);
        // Up to 10 team members is free: the licence starts straight away, with nothing to pay
        var free = seats <= FreeTeamMembers;
        var plan = free ? "free" : r.Plan is "yearly" ? "yearly" : "monthly";
        if (free) seats = FreeTeamMembers;

        if (CheckDetails(business, contact, email, dial, phone) is { } problem) return (400, new { ok = false, error = "bad_details", message = problem });
        if (username.Length < 3 || username.Any(char.IsWhiteSpace)) return (400, new { ok = false, error = "bad_username", message = "Choose a username of at least 3 characters, without spaces (your email address works)." });
        if (CheckPassword(username, password) is { } weak) return (400, new { ok = false, error = "weak_password", message = weak });

        if (licences.ForInstall(installId) is { Status: not "revoked" } existing)
            return existing.AccountId is { } aid && customers.GetAccount(aid) is { } already
                ? (409, new { ok = false, error = "already_registered", message = $"This business is already registered as \"{already.Username}\". Sign in at zonosoft.co.uk/portal." })
                : (409, new { ok = false, error = "already_licensed", message = "This business already has a licence." });
        // An existing ZonoSoft account (e.g. made on the website): the right password adds this business to it
        Account account;
        if (customers.FindByUsername(username) is { } known)
        {
            if (known.LockedUntilUtc is { } until && until > DateTime.UtcNow)
                return (429, new { ok = false, error = "locked", message = "Too many wrong passwords for that account. Try again in 15 minutes." });
            var right = Secrets.CheckPassword(password, known.PasswordHash);
            customers.LoginResult(known.Id, right);
            if (!right)
                return (409, new { ok = false, error = "username_taken",
                    message = "That username already has a ZonoSoft account. If it's yours, enter its password to add this business to it; otherwise choose another username." });
            account = known;
        }
        else
            account = customers.CreateAccount(username, password, business, contact, email, "", "");
        var (licence, _) = licences.Create(business, "", plan, seats, null, 1, "Registered from the app", status: free ? "active" : "pending",
            accountId: account.Id, secrets: secrets);
        licences.Activate(licence, installId, business, LicenceStore.DeviceLabel(r.Platform), Clip(r.Platform, 20), Clip(r.AppVersion, 20));
        licences.Log(licence.Id, "registered", $"{business} · {plan} · {seats} team members · account {account.Id}");
        if (free)
            return (200, new
            {
                ok = true,
                message = $"Registered. Your free licence for up to {FreeTeamMembers} team members has started: the app picks it up by itself in a moment. " +
                          "Sign in at zonosoft.co.uk/portal (with your username and password) to see your licence key, or to add more team members later.",
                username
            });
        var price = Price(plan, seats).ToString("0.##", CultureInfo.InvariantCulture);
        return (200, new
        {
            ok = true,
            message = $"Registered. Your licence ({plan}, {seats} team members, £{price}{(plan == "yearly" ? " a year" : " a month")}) " +
                      "starts as soon as you've paid — the app picks it up by itself. Pay by card or PayPal at zonosoft.co.uk/portal " +
                      "(sign in with your username and password); your licence key appears there once paid.",
            username
        });
    }

    /// <summary>From the website: a ZonoSoft account without a licence yet (the app's "Buy a licence" adds one to it).</summary>
    public (int Status, object Body, string? AccountId) WebRegister(WebRegisterRequest r)
    {
        lock (Registering) return WebRegisterOne(r);
    }

    private (int Status, object Body, string? AccountId) WebRegisterOne(WebRegisterRequest r)
    {
        var business = Clip(r.BusinessName, 80);
        var contact = Clip(r.ContactName, 80);
        var email = Clip(r.Email, 120);
        var dial = Clip(r.PhoneCountry, 10);
        var phone = Clip(r.Phone, 30);
        var username = Clip(r.Username, 120);
        var password = r.Password ?? "";
        if (r.AcceptTerms != true) return (400, new { ok = false, message = "Please agree to the terms and privacy notice." }, null);
        if (CheckDetails(business, contact, email, dial, phone) is { } problem) return (400, new { ok = false, message = problem }, null);
        if (username.Length < 3 || username.Any(char.IsWhiteSpace))
            return (400, new { ok = false, message = "Choose a username of at least 3 characters, without spaces (your email address works)." }, null);
        if (CheckPassword(username, password) is { } weak) return (400, new { ok = false, message = weak }, null);
        if (customers.UsernameTaken(username))
            // The same answer whoever has the username, so the sign-up page can't be used to find out who's a customer
            return (409, new { ok = false, message = "That username can't be used. If you already have an account, sign in; otherwise choose another username." }, null);
        var account = customers.CreateAccount(username, password, business, contact, email, "", "");
        licences.Log(null, "account created", account.Id + " (website)");
        return (200, new { ok = true }, account.Id);
    }

    // ---------- Portal ----------

    private const string WrongLogin = "That username or password isn't right.";

    /// <summary>
    /// Signs in. Wrong passwords lock that username for 15 minutes, but only from the address they came from (so
    /// someone else can't lock a customer out by typing their username); after many wrong passwords from all addresses
    /// it's locked everywhere. Each wrong try from an address makes the next answer to it slower.
    /// </summary>
    public async Task<(string? AccountId, string? Problem)> LoginAsync(LoginRequest r, string from)
    {
        var username = Clip(r.Username, 120);
        var password = r.Password ?? "";
        await Task.Delay(Attempts.Delay(from));
        if (Attempts.Blocked(from, username))
            return (null, "Too many wrong passwords. Try again in 15 minutes.");
        var account = username.Length == 0 ? null : customers.FindByUsername(username);
        if (account is null)
        {
            Secrets.SpendPasswordTime(password);
            Attempts.Failed(from, username);
            return (null, WrongLogin);
        }
        if (account.LockedUntilUtc is { } until && until > DateTime.UtcNow)
            return (null, "Too many wrong passwords. Try again in 15 minutes.");
        var ok = Secrets.CheckPassword(password, account.PasswordHash);
        customers.LoginResult(account.Id, ok);   // counts wrong passwords for the account-wide lock; sign-ins aren't logged
        if (!ok)
        {
            Attempts.Failed(from, username);
            return (null, WrongLogin);
        }
        Attempts.Succeeded(from, username);
        // Older passwords were hashed with fewer rounds: hashed again now, at today's strength
        if (Secrets.NeedsRehash(account.PasswordHash)) customers.SetPassword(account.Id, password);
        return (account.Id, null);
    }

    public object Me(string accountId)
    {
        var a = customers.GetAccount(accountId)!;
        return new
        {
            ok = true,
            a.Username, a.BusinessName, a.ContactName, a.Email,
            created = a.CreatedUtc,
            payOnline = payments.Enabled,
            canTrial = licences.ForAccount(accountId) is var all && (all.Count == 0 || all.Count(l => l.Status != "revoked") == 1 && all.All(l => l.Plan == "free" || l.Status == "revoked")),
            canFree = licences.ForAccount(accountId).All(l => l.Status == "revoked"),
            trialDays = TrialDays,
            freeTeamMembers = FreeTeamMembers,
            manageBilling = payments.Enabled && payments.HasCustomer(accountId),
            licences = licences.ForAccount(accountId).Select(stored => (Stored: stored, L: Effective(stored, LicenceService.UkToday(DateTime.UtcNow)))).Select(x => new
            {
                x.L.Id,
                // The key is shown once the licence has been paid for
                key = x.L.Status == "pending" ? null : licences.KeyOf(x.L.Id, secrets),
                subscription = payments.HasSubscription(x.L.Id),
                x.L.KeyHint,
                x.L.Plan,
                x.L.TeamSeats,
                paidUntil = x.L.Expires?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                status = x.L.Status == "active" && x.L.Expires is { } e && LicenceService.UkToday(DateTime.UtcNow) > e ? "expired" : x.L.Status,
                // A paid plan or trial that ended and carries on free ("monthly", "yearly" or "demo")
                lapsedFrom = x.L.Plan == "free" && x.Stored.Plan != "free" ? x.Stored.Plan : null,
                price = Price(x.L.Plan, x.L.TeamSeats),
                usedOn = licences.Activations(x.L.Id, includeReleased: false).Select(x => new { x.BusinessName, x.DeviceName, x.Platform, x.AppVersion, x.LastSeenUtc })
            })
        };
    }

    /// <summary>
    /// A licence to pay for from the website: the account's unpaid one (with the chosen plan and team members), or a new
    /// one. The customer enters its key in ZonoSoft HR (Settings → Licence) once it's paid.
    /// </summary>
    public (Licence? Licence, string? Problem) LicenceToPay(string accountId, BuyRequest r)
    {
        var account = customers.GetAccount(accountId)!;
        var mine = licences.ForAccount(accountId);
        var plan = r.Plan is "yearly" ? "yearly" : "monthly";
        var seats = Math.Clamp(r.TeamSeats ?? MinPaidTeamMembers, 1, 10000);
        if (seats < MinPaidTeamMembers)
            return (null, $"Up to {FreeTeamMembers} team members is free, so there's nothing to pay. Use the free plan's key in ZonoSoft HR.");
        // Buying on the free plan, or after (or during) the free trial, keeps that key, so the app carries on without a
        // new key. The licence is only changed once the payment arrives (from what the checkout was for).
        static bool Starter(Licence l) => l.Plan is "demo" or "free";
        var trial = r.LicenceId is { Length: > 0 } tid
            ? mine.FirstOrDefault(l => l.Id == tid && Starter(l))
            : mine.Where(l => Starter(l) && l.Status != "revoked").FirstOrDefault(_ => !mine.Any(o => !Starter(o) && o.Status != "revoked"));
        if (trial is not null) return (trial with { Plan = plan, TeamSeats = seats }, null);
        if (r.LicenceId is { Length: > 0 } id)
        {
            var chosen = mine.FirstOrDefault(l => l.Id == id);
            if (chosen is null) return (null, "That licence isn't on your account.");
            if (chosen.Status == "revoked") return (null, "That licence was cancelled. Email ZonoSoft@outlook.com.");
            if (payments.HasSubscription(chosen.Id) && chosen.Status == "active" && chosen.Expires is { } e && e >= LicenceService.UkToday(DateTime.UtcNow))
                return (null, "This licence is already paid by card. Use \"Manage payments\" to change the card or see invoices.");
            return (chosen, null);
        }
        if (mine.FirstOrDefault(l => l.Status == "pending") is { } unpaid)
        {
            licences.Update(unpaid.Id, null, null, plan, seats, null, false, null, null, null);
            return (licences.Get(unpaid.Id), null);
        }
        var (licence, _) = licences.Create(account.BusinessName, account.Email, plan, seats, null, 1, "Bought on the website",
            status: "pending", accountId: accountId, secrets: secrets);
        licences.Log(licence.Id, "registered", $"{account.BusinessName} · {plan} · {seats} team members · account {accountId} (website)");
        return (licence, null);
    }

    public string? UpdateDetails(string accountId, DetailsRequest r)
    {
        var business = Clip(r.BusinessName, 80);
        var contact = Clip(r.ContactName, 80);
        var email = Clip(r.Email, 120);
        var dial = Clip(r.PhoneCountry, 10);
        var phone = Clip(r.Phone, 30);
        if (CheckDetails(business, contact, email, dial, phone) is { } problem) return problem;
        customers.UpdateDetails(accountId, business, contact, email, "", "");
        return null;
    }

    /// <summary>Changing the password needs the current one; wrong tries count towards the same lock as signing in.</summary>
    public async Task<string?> ChangePasswordAsync(string accountId, PasswordRequest r)
    {
        var a = customers.GetAccount(accountId)!;
        var key = "account:" + accountId;
        await Task.Delay(Attempts.Delay(key));
        if (Attempts.Blocked(key, a.Username) || (a.LockedUntilUtc is { } until && until > DateTime.UtcNow))
            return "Too many wrong passwords. Try again in 15 minutes.";
        if (!Secrets.CheckPassword(r.Current ?? "", a.PasswordHash))
        {
            Attempts.Failed(key, a.Username);
            customers.LoginResult(accountId, false);
            return "The current password isn't right.";
        }
        Attempts.Succeeded(key, a.Username);
        if (CheckPassword(a.Username, r.New ?? "") is { } weak) return weak;
        customers.SetPassword(accountId, r.New!);
        return null;
    }
}

/// <summary>
/// Wrong portal passwords, kept in memory: per address and username (15-minute lock after 5), and per address overall
/// (each wrong try adds a delay, up to 5 seconds; 30 in 15 minutes blocks the address for 15 minutes).
/// </summary>
internal static class Attempts
{
    private static readonly object Gate = new();
    private static readonly Dictionary<string, (int Count, DateTime First, DateTime? Until)> ByKey = [];
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(15);

    private static (int Count, DateTime First, DateTime? Until) Get(string key, DateTime now)
    {
        if (ByKey.TryGetValue(key, out var v) && now - v.First < Window) return v;
        if (v.Until is { } u && u > now) return v;
        return (0, now, null);
    }

    public static bool Blocked(string from, string username)
    {
        var now = DateTime.UtcNow;
        lock (Gate)
            return Get("ip:" + from, now).Until > now || Get($"user:{from}|{username.ToLowerInvariant()}", now).Until > now;
    }

    public static TimeSpan Delay(string from)
    {
        lock (Gate) return TimeSpan.FromMilliseconds(Math.Min(5000, Get("ip:" + from, DateTime.UtcNow).Count * 250));
    }

    public static void Failed(string from, string username)
    {
        var now = DateTime.UtcNow;
        lock (Gate)
        {
            if (ByKey.Count > 100_000) ByKey.Clear();   // a flood of addresses can't use up the memory
            Bump("ip:" + from, 30, now);
            Bump($"user:{from}|{username.ToLowerInvariant()}", 5, now);
        }
    }

    public static void Succeeded(string from, string username)
    {
        lock (Gate) ByKey.Remove($"user:{from}|{username.ToLowerInvariant()}");
    }

    private static void Bump(string key, int limit, DateTime now)
    {
        var v = Get(key, now);
        v.Count++;
        if (v.Count >= limit) v = (0, now, now + Window);
        ByKey[key] = v;
    }
}
