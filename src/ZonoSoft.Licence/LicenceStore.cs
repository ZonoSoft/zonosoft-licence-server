using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;

namespace ZonoSoft.Licence;

public sealed record Licence(
    string Id, string KeyHint, string BusinessName, string Email, string Plan, int TeamSeats, DateOnly? Expires,
    int MaxActivations, string Status, string Notes, DateTime CreatedUtc, string? AccountId = null, string Product = Products.Default);

public sealed record Activation(
    long Id, string LicenceId, string InstallId, string BusinessName, string DeviceName, string Platform, string AppVersion,
    DateTime FirstSeenUtc, DateTime LastSeenUtc, bool Released);

/// <summary>
/// Licences and where they're activated, in SQLite. Licence keys are kept only as a hash; business names and email
/// addresses are encrypted (with the server's secret key, when given).
/// </summary>
public sealed class LicenceStore
{
    private readonly string _connection;
    private readonly Secrets? _secrets;

    private string Enc(string text) => _secrets is null ? text : _secrets.Protect(text);
    private string Dec(string stored) => _secrets is null ? stored : _secrets.UnprotectOrPlain(stored);
    private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";   // no 0/O, 1/I/L

    public LicenceStore(string path, Secrets? secrets = null)
    {
        _secrets = secrets;
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        _connection = new SqliteConnectionStringBuilder { DataSource = path, Pooling = true }.ToString();
        using var c = Open();
        Exec(c, """
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS licences (
                id TEXT PRIMARY KEY,
                key_hash TEXT NOT NULL UNIQUE,
                key_hint TEXT NOT NULL,
                business_name TEXT NOT NULL,
                email TEXT NOT NULL DEFAULT '',
                plan TEXT NOT NULL,
                team_seats INTEGER NOT NULL,
                expires TEXT NULL,
                max_activations INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'active',
                notes TEXT NOT NULL DEFAULT '',
                created TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS activations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                licence_id TEXT NOT NULL REFERENCES licences(id),
                install_id TEXT NOT NULL,
                business_name TEXT NOT NULL DEFAULT '',
                device_name TEXT NOT NULL DEFAULT '',
                platform TEXT NOT NULL DEFAULT '',
                app_version TEXT NOT NULL DEFAULT '',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                released INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS ix_activations_licence ON activations(licence_id);
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at TEXT NOT NULL,
                licence_id TEXT NULL,
                what TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                ip TEXT NOT NULL DEFAULT '');
            CREATE INDEX IF NOT EXISTS ix_activations_install ON activations(install_id);
            """);
        // v2: licences belong to a customer account; the key is also kept encrypted so the customer can see it in the portal
        AddColumn(c, "licences", "account_id", "TEXT NULL");
        AddColumn(c, "licences", "key_enc", "TEXT NOT NULL DEFAULT ''");
        // v7: which ZonoSoft software the licence is for
        AddColumn(c, "licences", "product", "TEXT NOT NULL DEFAULT 'zonosoft-hr'");
        // Whether the app registered for this business has had its first token (installs from before already had one)
        if (AddColumn(c, "activations", "token_sent", "INTEGER NOT NULL DEFAULT 0")) Exec(c, "UPDATE activations SET token_sent = 1;");
        // v8: Shifenza was renamed ZonoSoft HR (v0.39.0): its licences carry the new id
        Exec(c, "UPDATE licences SET product = 'zonosoft-hr' WHERE product = 'shifenza';");
        // v9: a portal account's licences are looked up by account
        Exec(c, "CREATE INDEX IF NOT EXISTS ix_licences_account ON licences(account_id);");

        // v6: cancelled licences can be deleted for good. Only the licence id and its key's hash are kept, so the key
        // can never work or be issued again; nothing about the business is kept.
        Exec(c, """
            CREATE TABLE IF NOT EXISTS deleted_licences (
                id TEXT PRIMARY KEY,
                key_hash TEXT NOT NULL,
                deleted TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_deleted_key ON deleted_licences(key_hash);
            """);

        // v3 (data minimisation): devices are only described by type, never by the computer's own name
        Exec(c, $"UPDATE activations SET device_name = {DeviceLabelSql} WHERE device_name <> {DeviceLabelSql};");
        ScrubActivationEvents(c);

        // v5: only sales and admin actions are kept in the events log, not what people do (activations, licence checks,
        // releases, sign-ins, downloads, updates). Remove any recorded before.
        if (Exec(c, $"DELETE FROM events WHERE what IN ({ActivityEventsSql});") > 0) Exec(c, "VACUUM;");

        // v4: IP addresses are never kept. Clear any recorded before, and squeeze them out of the file.
        if (Exec(c, "UPDATE events SET ip = '' WHERE ip <> '';") > 0) Exec(c, "VACUUM;");

        // v10: business names and email addresses encrypted
        if (_secrets is not null && EncryptOlderRows(c) > 0) Exec(c, "VACUUM;");
    }

    private int EncryptOlderRows(SqliteConnection c)
    {
        var rows = new List<(string Table, string Key, string Column, string Value)>();
        foreach (var (table, key, columns) in new[] { ("licences", "id", new[] { "business_name", "email" }), ("activations", "id", new[] { "business_name" }) })
            foreach (var column in columns)
            {
                using var q = c.CreateCommand();
                q.CommandText = $"SELECT {key}, {column} FROM {table} WHERE {column} <> '' AND {column} NOT LIKE 'e1:%';";
                using var r = q.ExecuteReader();
                while (r.Read()) rows.Add((table, Convert.ToString(r.GetValue(0), CultureInfo.InvariantCulture)!, column, r.GetString(1)));
            }
        using var tx = c.BeginTransaction();
        foreach (var (table, key, column, value) in rows)
        {
            using var u = c.CreateCommand();
            u.Transaction = tx;
            u.CommandText = $"UPDATE {table} SET {column} = $v WHERE {(table == "licences" ? "id" : "CAST(id AS TEXT)")} = $k;";
            u.Parameters.AddWithValue("$v", _secrets!.Protect(value));
            u.Parameters.AddWithValue("$k", key);
            u.ExecuteNonQuery();
        }
        tx.Commit();
        return rows.Count;
    }

    /// <summary>"Windows PC", "Android device"… — what the portal shows instead of a computer's own name.</summary>
    public static string DeviceLabel(string? platform) => (platform ?? "").ToLowerInvariant() switch
    {
        "windows" => "Windows PC",
        "android" => "Android device",
        "ios" => "iPhone or iPad",
        "mac" => "Mac",
        "linux" => "Linux PC",
        _ => "Device"
    };

    private const string DeviceLabelSql = """
        CASE lower(platform) WHEN 'windows' THEN 'Windows PC' WHEN 'android' THEN 'Android device' WHEN 'ios' THEN 'iPhone or iPad'
        WHEN 'mac' THEN 'Mac' WHEN 'linux' THEN 'Linux PC' ELSE 'Device' END
        """;

    /// <summary>Older "activated" log lines held the computer's name ("business · device · version"): remove it.</summary>
    private static void ScrubActivationEvents(SqliteConnection c)
    {
        var rows = new List<(long Id, string Detail)>();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT id, detail FROM events WHERE what = 'activated';";
            using var r = cmd.ExecuteReader();
            while (r.Read()) rows.Add((r.GetInt64(0), r.GetString(1)));
        }
        foreach (var (id, detail) in rows)
        {
            var parts = detail.Split(" · ");
            if (parts.Length < 3 || parts[^2] is "Windows PC" or "Android device" or "iPhone or iPad" or "Mac" or "Linux PC" or "Device") continue;
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE events SET detail = $d WHERE id = $id;";
            cmd.Parameters.AddWithValue("$d", string.Join(" · ", parts[..^2]) + " · " + parts[^1]);
            cmd.Parameters.AddWithValue("$id", id);
            cmd.ExecuteNonQuery();
        }
    }

    /// <summary>Records about failed or refused requests: kept only 12 months.</summary>
    public static readonly string[] ShortLivedEvents = ["admin-denied", "stripe-bad-signature", "vault downloaded"];

    /// <summary>
    /// Deletes what isn't kept: records of refused requests older than 12 months, sales and account records (payments,
    /// terms accepted, registrations, changes) once they're 6 years old, as UK record-keeping needs, and devices released
    /// from a licence over 2 years ago. Returns how many rows went.
    /// </summary>
    public int Prune(DateTime nowUtc)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        var shortList = string.Join(", ", ShortLivedEvents.Select((_, i) => "$s" + i));
        cmd.CommandText = $"""
            DELETE FROM events WHERE at < $year AND what IN ({shortList});
            DELETE FROM events WHERE at < $six;
            DELETE FROM activations WHERE released = 1 AND last_seen < $two;
            """;
        for (var i = 0; i < ShortLivedEvents.Length; i++) cmd.Parameters.AddWithValue("$s" + i, ShortLivedEvents[i]);
        cmd.Parameters.AddWithValue("$year", nowUtc.AddMonths(-12).ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$six", nowUtc.AddYears(-6).ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$two", nowUtc.AddYears(-2).ToString("O", CultureInfo.InvariantCulture));
        return cmd.ExecuteNonQuery();
    }

    /// <summary>Adds a column if it isn't there yet. True when it was added.</summary>
    private static bool AddColumn(SqliteConnection c, string table, string column, string type)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = $"SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = '{column}';";
        if ((long)cmd.ExecuteScalar()! != 0) return false;
        Exec(c, $"ALTER TABLE {table} ADD COLUMN {column} {type};");
        return true;
    }

    /// <summary>
    /// Marks the business's first token as sent. True only the first time, so the business id alone gets one token
    /// (after that the app refreshes with its token).
    /// </summary>
    public bool TakeFirstToken(string licenceId, string installId)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE activations SET token_sent = 1 WHERE licence_id = $l AND install_id = $i AND released = 0 AND token_sent = 0;";
        cmd.Parameters.AddWithValue("$l", licenceId);
        cmd.Parameters.AddWithValue("$i", installId);
        return cmd.ExecuteNonQuery() > 0;
    }

    private SqliteConnection Open()
    {
        var c = new SqliteConnection(_connection);
        c.Open();
        return c;
    }

    /// <summary>Kinds of event that recorded what people did rather than what they bought (no longer kept).</summary>
    public static readonly string[] ActivityEvents =
        ["activated", "activate-failed", "deactivated", "released", "portal-login", "portal-login-failed", "download", "update", "hello"];
    private static string ActivityEventsSql => string.Join(",", ActivityEvents.Select(e => "'" + e + "'"));

    private static int Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        return cmd.ExecuteNonQuery();
    }

    private static string Now() => DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture);

    // ---------- Keys ----------

    /// <summary>A new licence key like ZSFT-7KQ2M-XW4PD-3H9TF-NB6RC (100 random bits).</summary>
    public static string NewKey()
    {
        var bytes = RandomNumberGenerator.GetBytes(20);
        var chars = bytes.Select(b => Alphabet[b % Alphabet.Length]).ToArray();
        return "ZSFT-" + string.Join('-', Enumerable.Range(0, 4).Select(i => new string(chars, i * 5, 5)));
    }

    /// <summary>The key as typed, tidied: capitals, no spaces or dashes, without the four-letter prefix (ZSFT).</summary>
    public static string Normalise(string key)
    {
        var s = new string((key ?? "").ToUpperInvariant().Where(char.IsAsciiLetterOrDigit).ToArray());
        return s.Length == 24 ? s[4..] : s;
    }

    // The "zono-licence:" label is fixed: every issued key is stored as this hash, so changing it would stop all keys working
    public static string Hash(string key) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("zono-licence:" + Normalise(key))));

    // ---------- Licences ----------

    /// <summary>Makes a licence. Returns it and its key (shown once; only the hash is kept).</summary>
    public (Licence Licence, string Key) Create(string businessName, string email, string plan, int teamSeats, DateOnly? expires, int maxActivations, string notes,
        string status = "active", string? accountId = null, Secrets? secrets = null, string product = Products.Default)
    {
        var key = UnusedKey();
        var id = "L" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6));
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO licences(id, key_hash, key_hint, business_name, email, plan, team_seats, expires, max_activations, status, notes, created, account_id, key_enc, product)
            VALUES ($i,$h,$k,$b,$e,$p,$s,$x,$m,$st,$n,$c,$a,$ke,$pr);
            """;
        cmd.Parameters.AddWithValue("$i", id);
        cmd.Parameters.AddWithValue("$h", Hash(key));
        cmd.Parameters.AddWithValue("$pr", Products.Find(product)?.Id ?? Products.Default);
        cmd.Parameters.AddWithValue("$k", key[^5..]);
        cmd.Parameters.AddWithValue("$b", Enc(businessName.Trim()));
        cmd.Parameters.AddWithValue("$e", Enc(email.Trim()));
        cmd.Parameters.AddWithValue("$p", plan);
        cmd.Parameters.AddWithValue("$s", teamSeats);
        cmd.Parameters.AddWithValue("$x", expires is { } d ? d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : DBNull.Value);
        cmd.Parameters.AddWithValue("$m", maxActivations);
        cmd.Parameters.AddWithValue("$n", notes.Trim());
        cmd.Parameters.AddWithValue("$c", Now());
        cmd.Parameters.AddWithValue("$st", status);
        cmd.Parameters.AddWithValue("$a", (object?)accountId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$ke", secrets?.Protect(key) ?? "");
        cmd.ExecuteNonQuery();
        return (Get(id)!, key);
    }

    public Licence? Get(string id) => Query("SELECT * FROM licences WHERE id = $v;", id).FirstOrDefault();
    public Licence? FindByKey(string key) => Query("SELECT * FROM licences WHERE key_hash = $v;", Hash(key)).FirstOrDefault();
    public List<Licence> All() => Query("SELECT * FROM licences ORDER BY created DESC;", null);
    public List<Licence> ForAccount(string accountId) => Query("SELECT * FROM licences WHERE account_id = $v ORDER BY created DESC;", accountId);

    /// <summary>The licence a business (install id) is activated on, if any.</summary>
    public Licence? ForInstall(string installId) => Query("""
        SELECT l.* FROM licences l JOIN activations a ON a.licence_id = l.id
        WHERE a.install_id = $v AND a.released = 0 ORDER BY a.last_seen DESC LIMIT 1;
        """, installId).FirstOrDefault();

    /// <summary>The licence key, readable (only for licences made since keys were kept encrypted).</summary>
    public string? KeyOf(string id, Secrets secrets)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT key_enc FROM licences WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteScalar() is string { Length: > 0 } enc ? secrets.Unprotect(enc) : null;
    }

    public void SetAccount(string id, string accountId)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE licences SET account_id = $a WHERE id = $id;";
        cmd.Parameters.AddWithValue("$a", accountId);
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
    }

    private List<Licence> Query(string sql, string? value)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        if (value is not null) cmd.Parameters.AddWithValue("$v", value);
        using var r = cmd.ExecuteReader();
        var list = new List<Licence>();
        while (r.Read())
            list.Add(new Licence(r.GetString(r.GetOrdinal("id")), r.GetString(r.GetOrdinal("key_hint")), Dec(r.GetString(r.GetOrdinal("business_name"))),
                Dec(r.GetString(r.GetOrdinal("email"))), r.GetString(r.GetOrdinal("plan")), r.GetInt32(r.GetOrdinal("team_seats")),
                r.IsDBNull(r.GetOrdinal("expires")) ? null : DateOnly.ParseExact(r.GetString(r.GetOrdinal("expires")), "yyyy-MM-dd", CultureInfo.InvariantCulture),
                r.GetInt32(r.GetOrdinal("max_activations")), r.GetString(r.GetOrdinal("status")), r.GetString(r.GetOrdinal("notes")),
                DateTime.Parse(r.GetString(r.GetOrdinal("created")), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                r.IsDBNull(r.GetOrdinal("account_id")) ? null : r.GetString(r.GetOrdinal("account_id")),
                r.GetString(r.GetOrdinal("product"))));
        return list;
    }

    public void Update(string id, string? businessName, string? email, string? plan, int? teamSeats, DateOnly? expires, bool clearExpiry,
        int? maxActivations, string? status, string? notes, string? product = null)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        var sets = new List<string>();
        void Set(string col, object? value)
        {
            sets.Add($"{col} = ${col}");
            cmd.Parameters.AddWithValue("$" + col, value ?? DBNull.Value);
        }
        if (businessName is not null) Set("business_name", Enc(businessName.Trim()));
        if (email is not null) Set("email", Enc(email.Trim()));
        if (plan is not null) Set("plan", plan);
        if (teamSeats is not null) Set("team_seats", teamSeats);
        if (expires is { } d) Set("expires", d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
        else if (clearExpiry) Set("expires", null);
        if (maxActivations is not null) Set("max_activations", maxActivations);
        if (status is not null) Set("status", status);
        if (notes is not null) Set("notes", notes.Trim());
        if (Products.Find(product) is { } p) Set("product", p.Id);
        if (sets.Count == 0) return;
        cmd.CommandText = $"UPDATE licences SET {string.Join(", ", sets)} WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
    }

    /// <summary>A new key for a licence (the old key stops working; activations stay).</summary>
    public string NewKeyFor(string id, Secrets? secrets = null)
    {
        var key = UnusedKey();
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE licences SET key_hash = $h, key_hint = $k, key_enc = $ke WHERE id = $id;";
        cmd.Parameters.AddWithValue("$ke", secrets?.Protect(key) ?? "");
        cmd.Parameters.AddWithValue("$h", Hash(key));
        cmd.Parameters.AddWithValue("$k", key[^5..]);
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
        return key;
    }

    /// <summary>A new key that has never belonged to any licence, current or deleted.</summary>
    private string UnusedKey()
    {
        while (true)
        {
            var key = NewKey();
            var hash = Hash(key);
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT (SELECT COUNT(*) FROM licences WHERE key_hash = $h) + (SELECT COUNT(*) FROM deleted_licences WHERE key_hash = $h);";
            cmd.Parameters.AddWithValue("$h", hash);
            if (Convert.ToInt64(cmd.ExecuteScalar()) == 0) return key;
        }
    }

    // ---------- Deleting cancelled licences ----------

    public bool WasDeleted(string id) => Count("SELECT COUNT(*) FROM deleted_licences WHERE id = $v;", id) > 0;
    public bool KeyWasDeleted(string key) => Count("SELECT COUNT(*) FROM deleted_licences WHERE key_hash = $v;", Hash(key)) > 0;

    private long Count(string sql, string value)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.Parameters.AddWithValue("$v", value);
        return Convert.ToInt64(cmd.ExecuteScalar());
    }

    /// <summary>
    /// Deletes a cancelled licence for good: the licence, its activations, its log lines and its payment links.
    /// Its key (and id) are remembered only as a hash so they can never work again. Deleted data is overwritten in the file.
    /// Returns false unless the licence exists and is cancelled.
    /// </summary>
    public bool DeleteCancelled(string id)
    {
        using var c = Open();
        Exec(c, "PRAGMA secure_delete = ON;");
        using var tx = c.BeginTransaction();
        string? keyHash;
        using (var get = c.CreateCommand())
        {
            get.Transaction = tx;
            get.CommandText = "SELECT key_hash FROM licences WHERE id = $id AND status = 'revoked';";
            get.Parameters.AddWithValue("$id", id);
            keyHash = get.ExecuteScalar() as string;
        }
        if (keyHash is null) return false;
        var sqls = new List<string>
        {
            "INSERT OR REPLACE INTO deleted_licences(id, key_hash, deleted) VALUES ($id, $h, $now);",
            "DELETE FROM activations WHERE licence_id = $id;",
            "DELETE FROM events WHERE licence_id = $id;",
            "DELETE FROM licences WHERE id = $id;"
        };
        using (var t = c.CreateCommand())
        {
            t.Transaction = tx;
            t.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'stripe_links';";
            if (Convert.ToInt64(t.ExecuteScalar()) > 0) sqls.Add("DELETE FROM stripe_links WHERE local_id = $id;");
        }
        foreach (var sql in sqls)
        {
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = sql;
            cmd.Parameters.AddWithValue("$id", id);
            cmd.Parameters.AddWithValue("$h", keyHash);
            cmd.Parameters.AddWithValue("$now", Now());
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
        Exec(c, "PRAGMA wal_checkpoint(TRUNCATE);");
        return true;
    }

    // ---------- Activations ----------

    public List<Activation> Activations(string licenceId, bool includeReleased = true)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT * FROM activations WHERE licence_id = $l" + (includeReleased ? "" : " AND released = 0") + " ORDER BY last_seen DESC;";
        cmd.Parameters.AddWithValue("$l", licenceId);
        using var r = cmd.ExecuteReader();
        var list = new List<Activation>();
        while (r.Read())
            list.Add(new Activation(r.GetInt64(0), r.GetString(1), r.GetString(2), Dec(r.GetString(3)), r.GetString(4), r.GetString(5), r.GetString(6),
                DateTime.Parse(r.GetString(7), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                DateTime.Parse(r.GetString(8), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind), r.GetInt64(9) != 0));
        return list;
    }

    /// <summary>Records (or refreshes) an activation for an install. False when the licence has no free activations.</summary>
    /// <param name="refreshOnly">A licence check: only an existing activation is updated (one deactivated meanwhile isn't brought back).</param>
    public bool Activate(Licence licence, string installId, string businessName, string deviceName, string platform, string appVersion,
        bool refreshOnly = false)
    {
        deviceName = DeviceLabel(platform);   // never the computer's own name (older apps still send it)
        using var c = Open();
        // Counting and adding in one write transaction, so requests at the same moment can't go over the limit
        using var tx = c.BeginTransaction(deferred: false);
        long? existingId;
        long count;
        using (var q = c.CreateCommand())
        {
            q.Transaction = tx;
            q.CommandText = """
                SELECT (SELECT id FROM activations WHERE licence_id = $l AND install_id = $i AND released = 0 LIMIT 1),
                       (SELECT COUNT(*) FROM activations WHERE licence_id = $l AND released = 0);
                """;
            q.Parameters.AddWithValue("$l", licence.Id);
            q.Parameters.AddWithValue("$i", installId);
            using var r = q.ExecuteReader();
            r.Read();
            existingId = r.IsDBNull(0) ? null : r.GetInt64(0);
            count = r.GetInt64(1);
        }
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        if (existingId is { } id)
        {
            // A refresh sends no device type: keep what the activation recorded
            cmd.CommandText = """
                UPDATE activations SET last_seen = $t, business_name = $b,
                    device_name = CASE WHEN $p = '' THEN device_name ELSE $d END,
                    platform = CASE WHEN $p = '' THEN platform ELSE $p END,
                    app_version = CASE WHEN $v = '' THEN app_version ELSE $v END
                WHERE id = $id;
                """;
            cmd.Parameters.AddWithValue("$id", id);
        }
        else
        {
            if (refreshOnly || count >= licence.MaxActivations) return false;
            cmd.CommandText = """
                INSERT INTO activations(licence_id, install_id, business_name, device_name, platform, app_version, first_seen, last_seen, released)
                VALUES ($l,$i,$b,$d,$p,$v,$t,$t,0);
                """;
            cmd.Parameters.AddWithValue("$l", licence.Id);
            cmd.Parameters.AddWithValue("$i", installId);
        }
        cmd.Parameters.AddWithValue("$t", Now());
        cmd.Parameters.AddWithValue("$b", Enc(businessName));
        cmd.Parameters.AddWithValue("$d", deviceName);
        cmd.Parameters.AddWithValue("$p", platform);
        cmd.Parameters.AddWithValue("$v", appVersion);
        cmd.ExecuteNonQuery();
        tx.Commit();
        return true;
    }

    public bool IsActive(string licenceId, string installId) => Activations(licenceId, includeReleased: false).Any(a => a.InstallId == installId);

    public void Release(string licenceId, string installId)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE activations SET released = 1 WHERE licence_id = $l AND install_id = $i;";
        cmd.Parameters.AddWithValue("$l", licenceId);
        cmd.Parameters.AddWithValue("$i", installId);
        cmd.ExecuteNonQuery();
    }

    public void ReleaseById(long activationId)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE activations SET released = 1 WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", activationId);
        cmd.ExecuteNonQuery();
    }

    // ---------- Log ----------

    private static readonly object NoisyGate = new();
    private static readonly Dictionary<string, (DateTime Last, int Skipped)> Noisy = [];

    public void Log(string? licenceId, string what, string detail)
    {
        // Refused requests can come in floods: one record per kind every 10 minutes, with a count of the rest,
        // so they can't fill the log and hide real records
        if (ShortLivedEvents.Contains(what) && what != "vault downloaded")
        {
            lock (NoisyGate)
            {
                var now = DateTime.UtcNow;
                if (Noisy.TryGetValue(what, out var n) && now - n.Last < TimeSpan.FromMinutes(10))
                {
                    Noisy[what] = (n.Last, n.Skipped + 1);
                    return;
                }
                if (n.Skipped > 0) detail = (detail.Length > 0 ? detail + " · " : "") + $"{n.Skipped} more since the last record";
                Noisy[what] = (now, 0);
            }
        }
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT INTO events(at, licence_id, what, detail) VALUES ($a,$l,$w,$d);";
        cmd.Parameters.AddWithValue("$a", Now());
        cmd.Parameters.AddWithValue("$l", (object?)licenceId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$w", what);
        cmd.Parameters.AddWithValue("$d", detail);
        cmd.ExecuteNonQuery();
    }

    /// <summary>
    /// The activity log, filtered: what happened (exact kind), a date range (UK dates, inclusive), and words found in
    /// the detail, kind or licence id. Newest first, a page at a time; also says how many match in all.
    /// </summary>
    public (List<(string At, string? LicenceId, string What, string Detail)> Items, int Total) FindEvents(
        string? what, DateOnly? from, DateOnly? to, string? search, int page, int size)
    {
        using var c = Open();
        var where = new List<string>();
        using var count = c.CreateCommand();
        using var cmd = c.CreateCommand();
        void Param(string name, object value) { count.Parameters.AddWithValue(name, value); cmd.Parameters.AddWithValue(name, value); }
        if (!string.IsNullOrWhiteSpace(what)) { where.Add("what = $what"); Param("$what", what.Trim()); }
        // Stored times are UTC; a UK day runs from its local midnight
        var uk = LicenceService.Uk;
        if (from is { } f) { where.Add("at >= $from"); Param("$from", TimeZoneInfo.ConvertTimeToUtc(f.ToDateTime(TimeOnly.MinValue), uk).ToString("o", CultureInfo.InvariantCulture)); }
        if (to is { } t) { where.Add("at < $to"); Param("$to", TimeZoneInfo.ConvertTimeToUtc(t.AddDays(1).ToDateTime(TimeOnly.MinValue), uk).ToString("o", CultureInfo.InvariantCulture)); }
        if (!string.IsNullOrWhiteSpace(search))
        {
            where.Add("(detail LIKE $q ESCAPE '\\' OR what LIKE $q ESCAPE '\\' OR IFNULL(licence_id, '') LIKE $q ESCAPE '\\')");
            Param("$q", "%" + search.Trim().Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_") + "%");
        }
        var filter = where.Count == 0 ? "" : " WHERE " + string.Join(" AND ", where);
        count.CommandText = "SELECT COUNT(*) FROM events" + filter + ";";
        var total = Convert.ToInt32(count.ExecuteScalar(), CultureInfo.InvariantCulture);
        cmd.CommandText = "SELECT at, licence_id, what, detail FROM events" + filter + " ORDER BY id DESC LIMIT $n OFFSET $o;";
        cmd.Parameters.AddWithValue("$n", size);
        cmd.Parameters.AddWithValue("$o", Math.Max(0, page) * size);
        using var r = cmd.ExecuteReader();
        var list = new List<(string, string?, string, string)>();
        while (r.Read()) list.Add((r.GetString(0), r.IsDBNull(1) ? null : r.GetString(1), r.GetString(2), r.GetString(3)));
        return (list, total);
    }

    /// <summary>The kinds of thing in the log (for the filter list).</summary>
    public List<string> EventKinds()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT DISTINCT what FROM events ORDER BY what;";
        using var r = cmd.ExecuteReader();
        var list = new List<string>();
        while (r.Read()) list.Add(r.GetString(0));
        return list;
    }

    public List<(string At, string? LicenceId, string What, string Detail)> Events(int limit = 200)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT at, licence_id, what, detail FROM events ORDER BY id DESC LIMIT $n;";
        cmd.Parameters.AddWithValue("$n", limit);
        using var r = cmd.ExecuteReader();
        var list = new List<(string, string?, string, string)>();
        while (r.Read()) list.Add((r.GetString(0), r.IsDBNull(1) ? null : r.GetString(1), r.GetString(2), r.GetString(3)));
        return list;
    }

    /// <summary>A consistent copy of the database (for backups).</summary>
    public void BackupTo(string path)
    {
        using var c = Open();
        using var dest = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString());
        dest.Open();
        c.BackupDatabase(dest);
    }
}
