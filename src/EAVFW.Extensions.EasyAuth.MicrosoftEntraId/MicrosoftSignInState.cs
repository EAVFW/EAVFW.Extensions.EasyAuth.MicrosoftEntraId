using EAVFramework.Configuration;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId
{
    /// <summary>
    /// What the app remembers from the start of a sign-in until the answer comes. It is kept encrypted in a cookie, so
    /// only the browser that began the sign-in can finish it.
    /// </summary>
    internal sealed record MicrosoftSignInState(
        Guid HandleId, string State, string Nonce, string CodeVerifier, string RedirectUri, string ReturnUrl)
    {
        private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15);

        public string CodeChallenge => WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(CodeVerifier)));

        public static MicrosoftSignInState Begin(Guid handleId, string redirectUri, string returnUrl) =>
            new(handleId, NewSecret(), NewSecret(), NewSecret(), redirectUri, returnUrl);

        public void Save(HttpContext context, AuthenticationOptions options) =>
            context.Response.Cookies.Append(
                CookieName(State),
                Protector(context).Protect(JsonSerializer.Serialize(this), Lifetime),
                CookieFor(context, options, RedirectUri));

        /// <summary>
        /// The sign-in that <paramref name="state"/> belongs to, or null when this browser did not begin it. It can be
        /// taken once.
        /// </summary>
        public static MicrosoftSignInState Take(HttpContext context, AuthenticationOptions options, string state)
        {
            if (state is not { Length: 43 } || !state.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') ||
                context.Request.Cookies[CookieName(state)] is not { Length: > 0 } cookie)
                return null;

            try
            {
                var saved = JsonSerializer.Deserialize<MicrosoftSignInState>(Protector(context).Unprotect(cookie));
                context.Response.Cookies.Delete(CookieName(state), CookieFor(context, options, saved.RedirectUri));
                return AreEqual(saved.State, state) ? saved : null;
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        public static bool AreEqual(string left, string right) =>
            CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(left), Encoding.UTF8.GetBytes(right));

        private static string NewSecret() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));

        // Each sign-in has a cookie of its own, so two tabs do not disturb each other.
        private static string CookieName(string state) => $"eavfw.microsoft.{state[..16]}";

        private static ITimeLimitedDataProtector Protector(HttpContext context) =>
            context.RequestServices.GetRequiredService<IDataProtectionProvider>()
                .CreateProtector("EAVFW.Extensions.EasyAuth.MicrosoftEntraId.SignIn")
                .ToTimeLimitedDataProtector();

        /// <summary>
        /// Microsoft answers with a form from its own site, and a browser only sends a cookie along with it when the
        /// cookie is SameSite=None and Secure. Browsers accept that on http://localhost too.
        /// </summary>
        private static CookieOptions CookieFor(HttpContext context, AuthenticationOptions options, string redirectUri)
        {
            var secure = context.Request.IsHttps || options.CookieSecurePolicy == CookieSecurePolicy.Always;
            return new CookieOptions
            {
                HttpOnly = true,
                IsEssential = true,
                MaxAge = Lifetime,
                Path = new Uri(redirectUri).AbsolutePath,
                SameSite = secure ? SameSiteMode.None : SameSiteMode.Lax,
                Secure = secure,
            };
        }
    }
}
