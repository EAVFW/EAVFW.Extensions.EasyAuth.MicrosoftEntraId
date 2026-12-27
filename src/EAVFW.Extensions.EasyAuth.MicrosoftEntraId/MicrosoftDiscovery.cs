using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using System;
using System.Collections.Concurrent;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId
{
    /// <summary>The discovery document of one tenant, with its keys.</summary>
    internal sealed class TenantDocument(string address, IDocumentRetriever documents)
    {
        private readonly ConfigurationManager<OpenIdConnectConfiguration> kept = new(address, new OpenIdConnectConfigurationRetriever(), documents);

        public Task<OpenIdConnectConfiguration> GetAsync(CancellationToken cancel) => kept.GetConfigurationAsync(cancel);

        /// <summary>Reads the document now, because the tenant has taken a new key into use.</summary>
        public async Task<OpenIdConnectConfiguration> ReadAgainAsync(CancellationToken cancel)
        {
            kept.RequestRefresh();
            return await OpenIdConnectConfigurationRetriever.GetAsync(address, documents, cancel);
        }
    }

    /// <summary>Reads the endpoints and keys of a tenant from its discovery document and keeps them.</summary>
    internal sealed class MicrosoftDiscovery(IHttpClientFactory clients)
    {
        public const string HttpClientName = "MicrosoftEntraId";

        private const string PublicCloud = "https://login.microsoftonline.com";

        /// <summary>The tenant of all personal Microsoft accounts, which anybody can make.</summary>
        private const string PersonalAccounts = "9188040d-6c67-4c5b-b112-36a304b66dad";

        private const string TenantPlaceholder = "{tenantid}";

        private readonly ConcurrentDictionary<string, TenantDocument> tenants = new();

        public TenantDocument For(string authority, MicrosoftEntraIdEasyAuthOptions options) =>
            tenants.GetOrAdd($"{authority}/.well-known/openid-configuration", address => new(
                address,
                new DocumentRetriever(clients, options.RequireHttpsMetadata && !new Uri(address).IsLoopback)));

        /// <summary>The address of the tenant, or null when the app has not set one.</summary>
        public static string FindAuthority(MicrosoftEntraIdEasyAuthOptions options, HttpContext context)
        {
            if (!string.IsNullOrWhiteSpace(options.Authority))
                return options.Authority.Trim().TrimEnd('/');

            // An app that gives the address of the sign-in page has its keys beside it.
            if (options.GetMicrosoftAuthorizationUrl?.Invoke(context) is { } page &&
                page.IndexOf("/oauth2/", StringComparison.OrdinalIgnoreCase) is var end and > 0)
                return page[..end] + (page.Contains("/oauth2/v2.0/", StringComparison.OrdinalIgnoreCase) ? "/v2.0" : "");

            return string.IsNullOrWhiteSpace(options.TenantId) ? null : $"{PublicCloud}/{options.TenantId.Trim()}/v2.0";
        }

        /// <summary>True when people of many tenants can sign in at this address.</summary>
        public static bool IsShared(OpenIdConnectConfiguration configuration) =>
            configuration.Issuer.Contains(TenantPlaceholder, StringComparison.OrdinalIgnoreCase) ||
            configuration.Issuer.Contains(PersonalAccounts, StringComparison.OrdinalIgnoreCase);

        /// <summary>The issuer that a token of <paramref name="tenantId"/> must have.</summary>
        public static string IssuerFor(string issuer, string tenantId) =>
            issuer.Replace(TenantPlaceholder, tenantId, StringComparison.OrdinalIgnoreCase);

        private sealed class DocumentRetriever(IHttpClientFactory clients, bool requireHttps) : IDocumentRetriever
        {
            public Task<string> GetDocumentAsync(string address, CancellationToken cancel) =>
                new HttpDocumentRetriever(clients.CreateClient(HttpClientName)) { RequireHttps = requireHttps }.GetDocumentAsync(address, cancel);
        }
    }
}
