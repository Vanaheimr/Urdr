// ---------------------------------------------------------------------------
//  TsaServer
//  Hermod HTTPServer-hosted RFC 3161 TSA endpoint.
//
//  POST /  Content-Type: application/timestamp-query
//          Body: DER-encoded TimeStampReq
//
//  Response: Content-Type: application/timestamp-reply
//            Body: DER-encoded TimeStampResp
// ---------------------------------------------------------------------------

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Urdr;
using org.GraphDefined.Vanaheimr.Urdr.Asn1;

namespace TSA.Server
{

    public static class TSAServer
    {

        public const String MediaTypeQuery = TSAHTTPServer.MediaTypeQuery;
        public const String MediaTypeReply = TSAHTTPServer.MediaTypeReply;

        public static async Task RunAsync(
            IPPort                port,
            string                pfxPath,
            string?               pfxPassword,
            string?               defaultPolicyOid          = null,
            IEnumerable<string>?  acceptedPolicyOids        = null,
            Accuracy?             accuracy                  = null,
            bool                  includeAccuracy           = true,
            bool                  ordering                  = false,
            IPAddress?            listenAddress             = null,
            HTTPPath?             path                      = null,
            IEnumerable<string>?  acceptedHashAlgorithmOids = null,
            TimeProvider?         timeProvider              = null,
            CancellationToken     cancellationToken         = default)
        {

            var (cert, key, chain) = TsaCertificateFactory.LoadOrCreate(pfxPath, pfxPassword);
            var tsa = new TimeStampAuthority(
                cert,
                key,
                policyOid:                 defaultPolicyOid,
                acceptedPolicyOids:        acceptedPolicyOids,
                accuracy:                  accuracy,
                includeAccuracy:           includeAccuracy,
                ordering:                  ordering,
                timeProvider:              timeProvider,
                acceptedHashAlgorithmOids: acceptedHashAlgorithmOids,
                certificateChain:          chain);

            if (!tsa.IsCertificateValidAt((timeProvider ?? TimeProvider.System).GetUtcNow()))
                throw new InvalidOperationException($"The TSA certificate in '{pfxPath}' is expired or not yet valid.");

            var bindAddress  = listenAddress ?? IPv4Address.Any;
            var endpointPath = path          ?? HTTPPath.Root;

            await using var server = new TSAHTTPServer(
                tsa,
                IPAddress:  bindAddress,
                TCPPort:    port,
                Path:       endpointPath,
                OnError:    ex => Console.Error.WriteLine($"[TSA] failure: {ex}"));

            await server.Start().ConfigureAwait(false);

            Console.WriteLine($"[TSA] listening on http://{bindAddress}:{server.TCPPort}{endpointPath}  (cert={pfxPath}, chain={chain.Count})");

            try
            {
                await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Graceful shutdown requested.
            }

            await server.Stop("TSA server stopping").ConfigureAwait(false);

        }

    }

}
