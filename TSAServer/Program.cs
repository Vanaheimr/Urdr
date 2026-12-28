// ---------------------------------------------------------------------------
//  TSAServer - Program.cs
//
//  Usage:
//    TSAServer serve [--listen 0.0.0.0] [--port 8080] [--path /]
//                    [--pfx tsa.pfx] [--password ...]
//                    [--accuracy-seconds 1] [--accuracy-millis 500] [--accuracy-micros 250]
//                    [--no-accuracy] [--ordering]
//                    [--policy oid] [--accept-policy oid[,oid...]]
//                    [--accept-hash sha256,sha384,sha512]
// ---------------------------------------------------------------------------

#region Usings

using System.Globalization;

using TSA.Server;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Urdr.Asn1;

#endregion

namespace org.GraphDefined.Vanaheimr.Urdr.Server
{

    public static class Program
    {

        private static async Task<int> Serve(Dictionary<string, string> o)
        {
            var listenAddress             = o.TryGetValue("listen", out var addr) ? IPAddress.Parse(addr) : IPv4Address.Any;
            var port                      = o.TryGetValue("port",   out var p)    ? IPPort.Parse(p)       : IPPort.Parse(8080);
            var path                      = o.TryGetValue("path",   out var pa)   ? HTTPPath.Parse(pa)    : HTTPPath.Root;
            string pfx                    = o.GetValueOrDefault("pfx", "tsa.pfx");
            string? pwd                   = o.GetValueOrDefault("password");
            var includeAccuracy           = !o.ContainsKey("no-accuracy");
            var accuracy                  = includeAccuracy ? ParseAccuracy(o) : null;
            var ordering                  = o.ContainsKey("ordering");
            var defaultPolicyOid          = o.GetValueOrDefault("policy");
            var acceptedPolicyOids        = ParsePolicyList(o, defaultPolicyOid);
            var acceptedHashAlgorithmOids = ParseAcceptedHashes(o);

            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) => {
                e.Cancel = true;
                cts.Cancel();
            };

            await TSAServer.RunAsync(
                port,
                pfx,
                pwd,
                defaultPolicyOid,
                acceptedPolicyOids,
                accuracy,
                includeAccuracy,
                ordering,
                listenAddress,
                path,
                acceptedHashAlgorithmOids,
                cancellationToken: cts.Token);

            return 0;
        }

        private static IReadOnlyList<string>? ParsePolicyList(Dictionary<string, string> o, string? defaultPolicyOid)
        {
            var policies = new List<string>();
            if (!string.IsNullOrWhiteSpace(defaultPolicyOid))
                policies.Add(defaultPolicyOid);

            if (o.TryGetValue("accept-policy", out var raw))
            {
                policies.AddRange(
                    raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            }

            return policies.Count > 0 ? policies : null;
        }

        private static IReadOnlyList<string>? ParseAcceptedHashes(Dictionary<string, string> o)
        {
            if (!o.TryGetValue("accept-hash", out var raw) || string.IsNullOrWhiteSpace(raw))
                return null;

            return raw
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(name => name.ToLowerInvariant() switch
                {
                    "sha256" or "sha-256" or OIDMap.Sha256 => OIDMap.Sha256,
                    "sha384" or "sha-384" or OIDMap.Sha384 => OIDMap.Sha384,
                    "sha512" or "sha-512" or OIDMap.Sha512 => OIDMap.Sha512,
                    _ => throw new ArgumentException($"Unsupported hash algorithm '{name}'. Use sha256, sha384, or sha512.")
                })
                .ToArray();
        }

        private static Accuracy? ParseAccuracy(Dictionary<string, string> o)
        {
            int? seconds = TryParseInt(o, "accuracy-seconds");
            int? millis  = TryParseInt(o, "accuracy-millis");
            int? micros  = TryParseInt(o, "accuracy-micros");

            if (seconds is null && millis is null && micros is null)
                return null;

            return new Accuracy(seconds, millis, micros);
        }

        private static int? TryParseInt(Dictionary<string, string> o, string key)
            => o.TryGetValue(key, out var value)
                ? int.Parse(value, CultureInfo.InvariantCulture)
                : null;

        private static Dictionary<string, string> ParseOptions(IEnumerable<string> args)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var list = args.ToList();
            for (int i = 0; i < list.Count; i++)
            {
                var a = list[i];
                if (!a.StartsWith("--", StringComparison.Ordinal)) continue;
                string key = a[2..];
                string val = (i + 1 < list.Count && !list[i + 1].StartsWith("--", StringComparison.Ordinal))
                    ? list[++i] : "true";
                d[key] = val;
            }
            return d;
        }

        private static int PrintUsage()
        {

            Console.WriteLine("""
                TSAServer — hand-rolled RFC 3161 TimeStamping Authority (Hermod HTTPServer)

                Commands:
                  serve     [--listen 0.0.0.0] [--port 8080] [--path /]
                            [--pfx tsa.pfx] [--password ...]
                            [--accuracy-seconds 1] [--accuracy-millis 500] [--accuracy-micros 250]
                            [--no-accuracy] [--ordering]
                            [--policy oid] [--accept-policy oid[,oid...]]
                            [--accept-hash sha256,sha384,sha512]

                Examples:
                  dotnet run --project TSAServer -- serve
                  dotnet run --project TSAServer -- serve --port 8080 --path /tsa --ordering
                """);

            return 0;

        }

        public static async Task<Int32> Main(String[] args)
        {

            try
            {

                if (args.Length == 0)
                    return await Serve([]);

                var cmd  = args[0].ToLowerInvariant();
                var opts = ParseOptions(args.Skip(1));

                return cmd switch {
                    "serve"                    => await Serve(opts),
                    "--help" or "-h" or "help" => PrintUsage(),
                    _                          => PrintUsage()
                };

            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[TSAServer] {ex.Message}");
                return 1;
            }

        }

    }

}
