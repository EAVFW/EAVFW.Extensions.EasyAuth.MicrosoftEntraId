using Microsoft.AspNetCore.Http;
using System;
using System.Linq;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId
{
    /// <summary>Where the user goes after the sign-in: the redirectUri that the login page gives.</summary>
    internal static class ReturnAddress
    {
        // It is kept in a cookie, and browsers drop a cookie above 4 kB.
        private const int LongestAddress = 1500;

        /// <summary>The address, or null when there is none or it leads out of the app.</summary>
        public static string Find(HttpRequest request)
        {
            var address = request.Query["redirectUri"].ToString();
            if (address.Length is 0 or > LongestAddress || address.Contains('\\') || address.Any(char.IsControl))
                return null;

            var app = new Uri($"{request.Scheme}://{request.Host}");
            if (!Uri.TryCreate(app, address, out var target) || !IsInApp(app, target))
                return null;

            // The login page itself would start all over.
            return target.AbsolutePath.StartsWith($"{request.PathBase}/account/login", StringComparison.OrdinalIgnoreCase)
                ? null
                : target.AbsoluteUri;
        }

        private static bool IsInApp(Uri app, Uri target) =>
            target.Scheme is "http" or "https" &&
            (Uri.Compare(app, target, UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) == 0 ||
             // On a developer's machine the pages can come from a server on another port.
             (app.IsLoopback && target.IsLoopback));
    }
}
