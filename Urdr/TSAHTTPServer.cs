/*
 * Copyright (c) 2015-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Urdr <https://github.com/Vanaheimr/Urdr>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Urdr
{

    /// <summary>
    /// An RFC 3161 Time-Stamp Protocol (TSP) HTTP endpoint built on Hermod's <see cref="HTTPServer"/>.
    /// Can either run as a standalone HTTP/HTTPS server or attach to an existing <see cref="HTTPServer"/>
    /// (such as <c>NTSServerCLI</c> or any <c>WWCP_Node</c>) via <see cref="Attach"/>.
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    ///   <item><c>POST &lt;path&gt;</c> with <c>Content-Type: application/timestamp-query</c> and a DER-encoded
    ///     <c>TimeStampReq</c> body; replies <c>200 OK</c> with <c>Content-Type: application/timestamp-reply</c>
    ///     and a DER-encoded <c>TimeStampResp</c>.</item>
    ///   <item>Rejects wrong media types with <c>415 Unsupported Media Type</c> and oversized bodies with
    ///     <c>413 Request Entity Too Large</c>.</item>
    ///   <item>Optional <c>GET &lt;path&gt;</c> returns a short <c>text/plain</c> info banner.</item>
    /// </list>
    /// </remarks>
    public sealed class TSAHTTPServer : IAsyncDisposable, IDisposable
    {

        #region Constants

        public const String  MediaTypeQuery          = "application/timestamp-query";
        public const String  MediaTypeReply          = "application/timestamp-reply";
        public const Int32   DefaultMaxRequestBytes  = 16 * 1024;
        public const String  DefaultHTTPServerName   = "Vanaheimr Urdr-TSA/1.0";

        #endregion

        #region Data

        private Boolean disposed;

        #endregion

        #region Properties

        /// <summary>
        /// The underlying Hermod HTTP server.
        /// </summary>
        public HTTPServer          HTTPServer       { get; }

        /// <summary>
        /// The RFC 3161 Time Stamp Authority handling incoming requests.
        /// </summary>
        public TimeStampAuthority  Authority        { get; }

        /// <summary>
        /// The URL path on which the TSA endpoint is served.
        /// </summary>
        public HTTPPath            Path             { get; }

        /// <summary>
        /// The IP address the server listens on.
        /// </summary>
        public IPAddress           IPAddress        => HTTPServer.IPAddress;

        /// <summary>
        /// The TCP port the server listens on (reflects the OS-assigned port when started with <see cref="IPPort.Zero"/>).
        /// </summary>
        public IPPort              TCPPort          => HTTPServer.TCPPort;

        /// <summary>
        /// Maximum permitted size of an incoming DER TimeStampReq body in bytes.
        /// </summary>
        public Int32               MaxRequestBytes  { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a standalone Hermod HTTP/HTTPS server hosting the given <see cref="TimeStampAuthority"/>.
        /// </summary>
        /// <param name="Authority">The RFC 3161 Time Stamp Authority.</param>
        /// <param name="IPAddress">The IP address to bind to (default: <see cref="IPv4Address.Any"/>).</param>
        /// <param name="TCPPort">The TCP port to listen on (default: 8080; use <see cref="IPPort.Zero"/> for an ephemeral port).</param>
        /// <param name="Path">The HTTP path for the TSA endpoint (default: <c>/</c>).</param>
        /// <param name="ServerCertificateSelector">Optional TLS server certificate selector for HTTPS.</param>
        /// <param name="MaxRequestBytes">Maximum permitted request body size in bytes (default: 16 KiB).</param>
        /// <param name="HTTPServerName">Optional HTTP Server header value.</param>
        /// <param name="DNSClient">Optional DNS client passed to Hermod's HTTP server.</param>
        /// <param name="RegisterInfoGET">Whether to register an informational <c>GET</c> handler on <paramref name="Path"/>.</param>
        /// <param name="AutoStart">Whether to start listening immediately.</param>
        /// <param name="OnError">Optional callback invoked on unexpected internal server errors.</param>
        public TSAHTTPServer(TimeStampAuthority                  Authority,
                             IPAddress?                          IPAddress                   = null,
                             IPPort?                             TCPPort                     = null,
                             HTTPPath?                           Path                        = null,
                             ServerCertificateSelectorDelegate?  ServerCertificateSelector   = null,
                             Int32                               MaxRequestBytes             = DefaultMaxRequestBytes,
                             String?                             HTTPServerName              = null,
                             IDNSClient?                         DNSClient                   = null,
                             Boolean                             RegisterInfoGET             = true,
                             Boolean                             AutoStart                   = false,
                             Func<HTTPRequest, Boolean>?         AccessCheck                 = null,
                             Action<HTTPRequest>?                OnAccessDenied              = null,
                             Action<Byte[], Byte[]>?             OnProcessed                 = null,
                             Action<Exception>?                  OnError                     = null)
        {

            ArgumentNullException.ThrowIfNull(Authority);
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(MaxRequestBytes, 0);

            this.Authority        = Authority;
            this.Path             = Path ?? HTTPPath.Root;
            this.MaxRequestBytes  = MaxRequestBytes;

            this.HTTPServer       = new HTTPServer(
                                        IPAddress:                  IPAddress ?? IPv4Address.Any,
                                        TCPPort:                    TCPPort   ?? IPPort.Parse(8080),
                                        HTTPServerName:             HTTPServerName ?? DefaultHTTPServerName,
                                        ServerCertificateSelector:  ServerCertificateSelector,
                                        DNSClient:                  DNSClient,
                                        DisableMaintenanceTasks:    true,
                                        DisableWardenTasks:         true,
                                        AutoStart:                  false,
                                        MaxHTTPBodySize:            (UInt64) MaxRequestBytes,
                                        MaxBufferedHTTPBodySize:    (UInt64) MaxRequestBytes
                                    );

            Attach(
                this.HTTPServer,
                this.Authority,
                this.Path,
                HTTPHostname.Any,
                this.MaxRequestBytes,
                RegisterInfoGET,
                AccessCheck,
                OnAccessDenied,
                OnProcessed,
                OnError
            );

            if (AutoStart)
                this.HTTPServer.Start().GetAwaiter().GetResult();

        }

        #endregion


        #region (static) Attach(HTTPServer, Authority, ...)

        /// <summary>
        /// Register RFC 3161 TSA handlers (<c>POST</c> and optionally <c>GET</c>) on an existing
        /// Hermod <see cref="HTTPServer"/>.
        /// </summary>
        public static void Attach(HTTPServer                   HTTPServer,
                                  TimeStampAuthority           Authority,
                                  HTTPPath?                    Path              = null,
                                  HTTPHostname?                Hostname          = null,
                                  Int32                        MaxRequestBytes   = DefaultMaxRequestBytes,
                                  Boolean                      RegisterInfoGET   = true,
                                  Func<HTTPRequest, Boolean>?  AccessCheck       = null,
                                  Action<HTTPRequest>?         OnAccessDenied    = null,
                                  Action<Byte[], Byte[]>?      OnProcessed       = null,
                                  Action<Exception>?           OnError           = null)
        {

            ArgumentNullException.ThrowIfNull(HTTPServer);
            ArgumentNullException.ThrowIfNull(Authority);
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(MaxRequestBytes, 0);

            var endpointPath = Path     ?? HTTPPath.Root;
            var host         = Hostname ?? HTTPHostname.Any;

            HTTPServer.AddMethodCallback(
                host,
                HTTPMethod.POST,
                endpointPath,
                HTTPDelegate: request => HandlePostAsync(
                                             request,
                                             Authority,
                                             MaxRequestBytes,
                                             AccessCheck,
                                             OnAccessDenied,
                                             OnProcessed,
                                             OnError
                                         )
            );

            if (RegisterInfoGET)
            {
                HTTPServer.AddMethodCallback(
                    host,
                    HTTPMethod.GET,
                    endpointPath,
                    HTTPDelegate: request => {

                        if (AccessCheck is not null && !AccessCheck(request))
                        {
                            OnAccessDenied?.Invoke(request);
                            return Task.FromResult(
                                new HTTPResponse.Builder(request) {
                                    HTTPStatusCode  = HTTPStatusCode.Forbidden,
                                    ContentType     = HTTPContentType.Text.PLAIN,
                                    Content         = "Access denied.".ToUTF8Bytes(),
                                    Connection      = ConnectionType.Close
                                }.AsImmutable
                            );
                        }

                        return Task.FromResult(
                            new HTTPResponse.Builder(request) {
                                HTTPStatusCode  = HTTPStatusCode.OK,
                                ContentType     = HTTPContentType.Text.PLAIN,
                                Content         = ("RFC 3161 TimeStampingAuthority\n" +
                                                   $"POST DER-encoded TimeStampReq with Content-Type '{MediaTypeQuery}'.\n")
                                                      .ToUTF8Bytes()
                            }.AsImmutable
                        );

                    }
                );
            }

        }

        #endregion

        #region Start() / Stop(...)

        /// <summary>
        /// Start listening for incoming RFC 3161 HTTP requests.
        /// </summary>
        public Task Start()
            => HTTPServer.Start();

        /// <summary>
        /// Stop listening and close active connections on the underlying Hermod HTTP server.
        /// </summary>
        public Task Stop(String? Message = null)
            => HTTPServer.Stop(Message: Message);

        #endregion


        #region (private static) HandlePostAsync(Request, Authority, MaxRequestBytes, OnError)

        private static async Task<HTTPResponse> HandlePostAsync(HTTPRequest                  Request,
                                                                TimeStampAuthority           Authority,
                                                                Int32                        MaxRequestBytes,
                                                                Func<HTTPRequest, Boolean>?  AccessCheck,
                                                                Action<HTTPRequest>?         OnAccessDenied,
                                                                Action<Byte[], Byte[]>?      OnProcessed,
                                                                Action<Exception>?           OnError)
        {

            if (AccessCheck is not null && !AccessCheck(Request))
            {
                OnAccessDenied?.Invoke(Request);
                return new HTTPResponse.Builder(Request) {
                           HTTPStatusCode  = HTTPStatusCode.Forbidden,
                           ContentType     = HTTPContentType.Text.PLAIN,
                           Content         = "Access denied.".ToUTF8Bytes(),
                           Connection      = ConnectionType.Close
                       }.AsImmutable;
            }

            var contentType = Request.ContentType;
            var mediaType   = contentType is not null
                                  ? $"{contentType.MediaMainType}/{contentType.MediaSubType}"
                                  : null;

            if (!String.Equals(mediaType, MediaTypeQuery, StringComparison.OrdinalIgnoreCase))
            {
                return new HTTPResponse.Builder(Request) {
                           HTTPStatusCode  = HTTPStatusCode.UnsupportedMediaType,
                           ContentType     = HTTPContentType.Text.PLAIN,
                           Content         = $"Expected Content-Type '{MediaTypeQuery}'.".ToUTF8Bytes(),
                           Connection      = ConnectionType.Close
                       }.AsImmutable;
            }

            if (Request.ContentLength.HasValue && Request.ContentLength.Value > (UInt64) MaxRequestBytes)
            {
                return new HTTPResponse.Builder(Request) {
                           HTTPStatusCode  = HTTPStatusCode.RequestEntityTooLarge,
                           ContentType     = HTTPContentType.Text.PLAIN,
                           Content         = $"Timestamp request exceeds maximum size of {MaxRequestBytes} bytes.".ToUTF8Bytes(),
                           Connection      = ConnectionType.Close
                       }.AsImmutable;
            }

            Byte[]? requestDer;
            try
            {
                requestDer = await ReadRequestBodyAsync(
                                       Request,
                                       MaxRequestBytes,
                                       Request.CancellationToken
                                   ).ConfigureAwait(false);
            }
            catch (HTTPBodyTooLargeException)
            {
                requestDer = null;
            }

            if (requestDer is null)
            {
                return new HTTPResponse.Builder(Request) {
                           HTTPStatusCode  = HTTPStatusCode.RequestEntityTooLarge,
                           ContentType     = HTTPContentType.Text.PLAIN,
                           Content         = $"Timestamp request exceeds maximum size of {MaxRequestBytes} bytes.".ToUTF8Bytes(),
                           Connection      = ConnectionType.Close
                       }.AsImmutable;
            }

            Byte[] replyDer;
            try
            {
                replyDer = Authority.Process(requestDer);
                OnProcessed?.Invoke(requestDer, replyDer);
            }
            catch (Exception ex)
            {
                OnError?.Invoke(ex);
                return new HTTPResponse.Builder(Request) {
                           HTTPStatusCode  = HTTPStatusCode.InternalServerError,
                           ContentType     = HTTPContentType.Text.PLAIN,
                           Content         = "Internal TSA error.".ToUTF8Bytes(),
                           Connection      = ConnectionType.Close
                       }.AsImmutable;
            }

            return new HTTPResponse.Builder(Request) {
                       HTTPStatusCode  = HTTPStatusCode.OK,
                       ContentType     = TSAClient.TimeStampReply,
                       Content         = replyDer
                   }.AsImmutable;

        }

        private static async Task<Byte[]?> ReadRequestBodyAsync(HTTPRequest        Request,
                                                                Int32              MaxBytes,
                                                                CancellationToken  CancellationToken)
        {

            if (Request.HTTPBodyStream is not null)
            {
                var buffer = new Byte[4096];
                using var ms = new MemoryStream();

                while (true)
                {
                    var read = await Request.HTTPBodyStream.ReadAsync(buffer, CancellationToken).ConfigureAwait(false);
                    if (read == 0)
                        return ms.ToArray();

                    if (ms.Length + read > MaxBytes)
                        return null;

                    ms.Write(buffer, 0, read);
                }
            }

            var body = Request.HTTPBody ?? [];
            return body.Length > MaxBytes
                       ? null
                       : body;

        }

        #endregion


        #region Dispose() / DisposeAsync()

        public void Dispose()
        {
            if (disposed)
                return;

            disposed = true;
            HTTPServer.Dispose();
        }

        public async ValueTask DisposeAsync()
        {
            if (disposed)
                return;

            disposed = true;
            await HTTPServer.DisposeAsync().ConfigureAwait(false);
        }

        #endregion

    }

}
