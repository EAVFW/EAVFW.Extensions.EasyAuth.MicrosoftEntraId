using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId
{
    /// <summary>Checks that an id token was made by the tenant, for this app and for this sign-in.</summary>
    internal static class MicrosoftIdToken
    {
        /// <summary>The checked token.</summary>
        /// <exception cref="SecurityTokenException">The token is refused; the message tells why.</exception>
        public static async Task<JsonWebToken> ValidateAsync(
            string token, TenantDocument tenant, string clientId, string nonce, CancellationToken cancel)
        {
            var result = await ValidateAsync(token, await tenant.GetAsync(cancel), clientId);

            // The tenant can change its keys at any time.
            if (result.Exception is SecurityTokenSignatureKeyNotFoundException)
                result = await ValidateAsync(token, await tenant.ReadAgainAsync(cancel), clientId);

            if (!result.IsValid)
                throw result.Exception as SecurityTokenException ?? new SecurityTokenException("The token is not valid.", result.Exception);

            var jwt = (JsonWebToken)result.SecurityToken;
            if (jwt.FindValue("nonce") is not { } answered || !MicrosoftSignInState.AreEqual(answered, nonce))
                throw new SecurityTokenException("The token has the nonce of another sign-in.");

            return jwt;
        }

        public static string FindValue(this JsonWebToken token, string claim) =>
            token.Claims.FirstOrDefault(c => c.Type == claim)?.Value;

        private static Task<TokenValidationResult> ValidateAsync(string token, OpenIdConnectConfiguration tenant, string clientId) =>
            new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
            {
                ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(tenant),
                ValidAudience = clientId,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                IssuerValidatorUsingConfiguration = (issuer, jwt, _, configuration) => ValidateIssuer(issuer, jwt, configuration),
                IssuerSigningKeyValidatorUsingConfiguration = (key, jwt, _, configuration) => IsKeyOfIssuer(key, jwt, configuration),
                ValidateIssuerSigningKey = true,
            });

        private static string ValidateIssuer(string issuer, SecurityToken token, BaseConfiguration configuration)
        {
            var expected = configuration.Issuer;
            if (MicrosoftDiscovery.IssuerFor(expected, "") != expected)
                expected = Guid.TryParse(((JsonWebToken)token).FindValue("tid"), out var tenant)
                    ? MicrosoftDiscovery.IssuerFor(expected, tenant.ToString())
                    : throw new SecurityTokenInvalidIssuerException("The token names no tenant.");

            return string.Equals(issuer, expected, StringComparison.Ordinal)
                ? issuer
                : throw new SecurityTokenInvalidIssuerException($"The issuer is {issuer}, not {expected}.");
        }

        /// <summary>
        /// The keys of a shared address belong to different issuers, and each key tells which.
        /// </summary>
        private static bool IsKeyOfIssuer(SecurityKey key, SecurityToken token, BaseConfiguration configuration)
        {
            var issuer = (configuration as OpenIdConnectConfiguration)?.JsonWebKeySet?.Keys
                .FirstOrDefault(candidate => candidate.Kid == key.KeyId)?.AdditionalData
                .Where(data => data.Key == "issuer").Select(data => data.Value?.ToString()).FirstOrDefault();

            return string.IsNullOrEmpty(issuer)
                || MicrosoftDiscovery.IssuerFor(configuration.Issuer, "") == configuration.Issuer
                || MicrosoftDiscovery.IssuerFor(issuer, ((JsonWebToken)token).FindValue("tid") ?? "") == token.Issuer;
        }
    }
}
