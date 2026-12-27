using EAVFramework.Extensions;
using Microsoft.AspNetCore.Http;
using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId
{
    /// <summary>The settings of the Microsoft sign-in, read from the section EAVEasyAuth:MicrosoftEntraId.</summary>
    public class MicrosoftEntraIdEasyAuthOptions
    {
        public const string SectionName = "EAVEasyAuth:MicrosoftEntraId";

        /// <summary>
        /// The Entra Client ID (applicationid) used to authenticate with EntraID
        /// </summary>
        public string ClientId { get; set; }

        /// <summary>
        /// The Entra Client Secret used to authenticate with EntraID
        /// </summary>
        public string ClientSecret { get; set; }

        /// <summary>
        /// The id of the tenant whose users can sign in. "organizations" and "common" let users of every tenant
        /// come as far as <see cref="AllowedTenants"/>.
        /// </summary>
        public string TenantId { get; set; }

        /// <summary>
        /// The address of the tenant, such as https://login.microsoftonline.us/{tenant}/v2.0. The endpoints and keys
        /// are read from its OpenID Connect discovery document. Without it the public cloud and
        /// <see cref="TenantId"/> are used.
        /// </summary>
        public string Authority { get; set; }

        /// <summary>
        /// Demands https for <see cref="Authority"/>. An address on this machine can always use http.
        /// </summary>
        public bool RequireHttpsMetadata { get; set; } = true;

        /// <summary>
        /// The ids of the tenants whose users can sign in. Empty means the tenant of <see cref="TenantId"/>.
        /// </summary>
        public List<string> AllowedTenants { get; set; } = new List<string>();

        /// <summary>
        /// If provided the user should be part of this groupid to be given access
        /// </summary>
        public string GroupId { get; set; }

        /// <summary>
        /// Writes the answer with the tokens to the log. Only for finding an error, never in production.
        /// </summary>
        public bool LogTokenResponse { get; set; } = false;

        public string Scope { get; set; } = "openid email profile";

        /// <summary>
        /// What Microsoft asks the user for, such as "select_account". Empty leaves it to Microsoft.
        /// </summary>
        public string Prompt { get; set; }

        /// <summary>Replaces the address of the sign-in page from the discovery document.</summary>
        public Func<HttpContext, string> GetMicrosoftAuthorizationUrl { get; set; }

        /// <summary>Replaces the address of the token endpoint from the discovery document.</summary>
        public Func<HttpContext, string> GetMicrosoftTokenEndpoint { get; set; }

        /// <summary>
        /// Finds the user from the checked claims of the token. An empty id turns the person away. Without it the
        /// FindIdentity of the app is asked with the mail address of the token.
        /// </summary>
        public Func<OnCallbackRequest, IEnumerable<Claim>, Task<Guid>> FindIdentityAsync { get; set; }

        /// <summary>
        /// Names of security groups in the app and the ids of the groups in Entra they follow.
        /// </summary>
        public Dictionary<string, string> AccessGroups { get; set; } = new Dictionary<string, string>();

        /// <summary>True when the app gave no tenant and the registration chose "common" for it.</summary>
        internal bool TenantIsAssumed { get; set; }
    }
}
