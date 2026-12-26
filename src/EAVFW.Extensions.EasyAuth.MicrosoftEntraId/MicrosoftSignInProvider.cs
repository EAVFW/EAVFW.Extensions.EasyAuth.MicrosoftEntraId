using EAVFramework.Authentication;
using EAVFramework.Authentication.Passwordless;
using EAVFramework.Configuration;
using EAVFramework.Extensions;
using IdentityModel.Client;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Claims;
using System.Threading.Tasks;
using static IdentityModel.OidcConstants;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId
{
    /// <summary>
    /// Sign-in with Microsoft Entra ID: the authorization code flow of OpenID Connect with PKCE. The framework keeps
    /// one instance for all requests, so nothing about a request is kept in fields.
    /// </summary>
    public class MicrosoftSignInProvider : DefaultAuthProvider
    {
        private static readonly string[] AnswerFields = ["code", "state", "error", "error_subcode", "error_description"];

        private readonly IOptions<MicrosoftEntraIdEasyAuthOptions> _options;
        private readonly ILogger _logger;
        private readonly IHttpClientFactory _clientFactory;

        public MicrosoftSignInProvider() : base("MicrosoftEntraId", HttpMethod.Post)
        {
            // The browser keeps the state of the sign-in, so a visit to the start address writes nothing in the database.
            UseTicketStore = false;
        }

        [ActivatorUtilitiesConstructor]
        public MicrosoftSignInProvider(
            IOptions<MicrosoftEntraIdEasyAuthOptions> options, ILoggerFactory loggerFactory, IHttpClientFactory clientFactory) : this()
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
            _logger = loggerFactory.CreateLogger("MicrosoftEntraEasyAuthProvider");
            _clientFactory = clientFactory ?? throw new ArgumentNullException(nameof(clientFactory));
        }

        protected MicrosoftEntraIdEasyAuthOptions Options => _options.Value;

        protected ILogger Logger => _logger;

        public override async Task<OnAuthenticateResult> OnAuthenticate(OnAuthenticateRequest authenticateRequest)
        {
            var context = authenticateRequest.HttpContext;
            var authority = MicrosoftDiscovery.FindAuthority(Options, context);
            if (authority == null || string.IsNullOrWhiteSpace(Options.ClientId))
            {
                _logger.LogError("Microsoft sign-in is not set up. Set {Section}:ClientId, :ClientSecret and :TenantId or :Authority",
                    MicrosoftEntraIdEasyAuthOptions.SectionName);
                return MicrosoftSignInFailure.NotConfigured.ToStartResult();
            }

            OpenIdConnectConfiguration configuration;
            try
            {
                configuration = await Discovery(context, authority).GetAsync(context.RequestAborted);
            }
            catch (Exception exception) when (!context.RequestAborted.IsCancellationRequested)
            {
                _logger.LogError(exception, "The discovery document of {Authority} could not be read", authority);
                return MicrosoftSignInFailure.Unavailable.ToStartResult();
            }

            if (MicrosoftDiscovery.IsShared(configuration) && Options.AllowedTenants.Count == 0)
            {
                if (Options.FindIdentityAsync == null)
                {
                    _logger.LogError("People of every tenant can come to {Authority}. Set {Section}:AllowedTenants, or find the user with FindIdentityAsync",
                        authority, MicrosoftEntraIdEasyAuthOptions.SectionName);
                    return MicrosoftSignInFailure.NotConfigured.ToStartResult();
                }

                if (Options.TenantIsAssumed)
                    _logger.LogWarning("{Section}:TenantId is not set, so users of every tenant are sent to FindIdentityAsync. Set it to the id of your tenant",
                        MicrosoftEntraIdEasyAuthOptions.SectionName);
            }

            var state = MicrosoftSignInState.Begin(
                authenticateRequest.HandleId,
                new Uri(authenticateRequest.CallbackUrl).GetLeftPart(UriPartial.Path),
                ReturnAddress.Find(context.Request));
            state.Save(context, authenticateRequest.Options);

            context.Response.Headers.CacheControl = "no-store";
            context.Response.Redirect(new RequestUrl(Options.GetMicrosoftAuthorizationUrl?.Invoke(context) ?? configuration.AuthorizationEndpoint)
                .CreateAuthorizeUrl(
                    clientId: Options.ClientId,
                    responseType: ResponseTypes.Code,
                    scope: Options.Scope,
                    redirectUri: state.RedirectUri,
                    state: state.State,
                    nonce: state.Nonce,
                    loginHint: string.IsNullOrWhiteSpace(authenticateRequest.Email) ? null : authenticateRequest.Email,
                    prompt: string.IsNullOrWhiteSpace(Options.Prompt) ? null : Options.Prompt,
                    responseMode: ResponseModes.FormPost,
                    codeChallenge: state.CodeChallenge,
                    codeChallengeMethod: CodeChallengeMethods.Sha256));

            return new OnAuthenticateResult { Success = true };
        }

        public override async Task PopulateCallbackRequest(OnCallbackRequest request)
        {
            var http = request.HttpContext.Request;
            var form = http.HasFormContentType ? await http.ReadFormAsync() : FormCollection.Empty;

            foreach (var field in AnswerFields)
                request.Props[field] = form[field];
        }

        public override async Task<OnCallBackResult> OnCallback(OnCallbackRequest request)
        {
            string Answer(string field) => request.Props[field].ToString();

            var context = request.HttpContext;
            var state = MicrosoftSignInState.Take(context, request.Options, Answer("state"));
            if (state == null)
            {
                _logger.LogWarning("The answer belongs to no sign-in that this browser began");
                return MicrosoftSignInFailure.Expired.ToCallbackResult();
            }

            if (Answer("error") is { Length: > 0 } error)
            {
                _logger.LogWarning("Microsoft answered with {Error}: {Description}", error, Answer("error_description"));
                return MicrosoftSignInFailure.FromMicrosoft(error, Answer("error_subcode"), Answer("error_description")).ToCallbackResult();
            }

            var (token, failure) = await RedeemAsync(context, state, Answer("code"));
            if (failure != null)
                return failure.ToCallbackResult();

            // The framework reads these two when the sign-in is done.
            request.HandleId = state.HandleId;
            request.RedirectUri = state.ReturnUrl;

            var (userId, refusal) = await FindUserAsync(request, token);
            if (refusal != null)
                return refusal.ToCallbackResult();

            return new OnCallBackResult
            {
                Principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(JwtRegisteredClaimNames.Sub, userId.ToString())], AuthenticationName)),
                Success = true,
            };
        }

        /// <summary>Runs when the user is found, before the sign-in is done.</summary>
        protected virtual Task OnUserFoundAsync(HttpContext context, Guid userId, IReadOnlyCollection<Claim> claims) => Task.CompletedTask;

        private TenantDocument Discovery(HttpContext context, string authority) =>
            context.RequestServices.GetRequiredService<MicrosoftDiscovery>().For(authority, Options);

        /// <summary>Exchanges the code for a token and checks it.</summary>
        private async Task<(JsonWebToken Token, MicrosoftSignInFailure Failure)> RedeemAsync(HttpContext context, MicrosoftSignInState state, string code)
        {
            try
            {
                var tenant = Discovery(context, MicrosoftDiscovery.FindAuthority(Options, context));
                var response = await _clientFactory.CreateClient(MicrosoftDiscovery.HttpClientName).RequestAuthorizationCodeTokenAsync(new AuthorizationCodeTokenRequest
                {
                    Address = Options.GetMicrosoftTokenEndpoint?.Invoke(context) ?? (await tenant.GetAsync(context.RequestAborted)).TokenEndpoint,
                    ClientCredentialStyle = ClientCredentialStyle.PostBody,
                    ClientId = Options.ClientId,
                    ClientSecret = Options.ClientSecret,
                    Code = code,
                    CodeVerifier = state.CodeVerifier,
                    RedirectUri = state.RedirectUri,
                }, context.RequestAborted);

                if (response.IsError || string.IsNullOrEmpty(response.IdentityToken))
                {
                    _logger.LogError(response.Exception, "The code could not be exchanged for a token: {Error} {Description}", response.Error, response.ErrorDescription);
                    return (null, MicrosoftSignInFailure.Refused);
                }

                var token = await MicrosoftIdToken.ValidateAsync(response.IdentityToken, tenant, Options.ClientId, state.Nonce, context.RequestAborted);
                if (Options.LogTokenResponse)
                    _logger.LogInformation("The answer of the token endpoint: {Response}", response.Raw);

                return (token, null);
            }
            catch (SecurityTokenException exception)
            {
                _logger.LogError(exception, "The token from Microsoft is refused");
                return (null, MicrosoftSignInFailure.TokenInvalid);
            }
            catch (Exception exception) when (!context.RequestAborted.IsCancellationRequested)
            {
                _logger.LogError(exception, "The code could not be exchanged for a token");
                return (null, MicrosoftSignInFailure.Unavailable);
            }
        }

        private async Task<(Guid UserId, MicrosoftSignInFailure Refusal)> FindUserAsync(OnCallbackRequest request, JsonWebToken token)
        {
            var person = token.FindValue("oid") ?? token.Subject;
            var tenant = token.FindValue("tid");
            if (Options.AllowedTenants.Count > 0 && !Options.AllowedTenants.Contains(tenant, StringComparer.OrdinalIgnoreCase))
            {
                _logger.LogWarning("{Person} is refused: the tenant {Tenant} is not one of the allowed", person, tenant);
                return (default, MicrosoftSignInFailure.TenantNotAllowed);
            }

            var claims = token.Claims.ToList();
            if (!string.IsNullOrEmpty(Options.GroupId) &&
                !claims.Any(c => c.Type == "groups" && string.Equals(c.Value, Options.GroupId, StringComparison.OrdinalIgnoreCase)))
            {
                _logger.LogWarning("{Person} is refused: the token does not have the group {Group}", person, Options.GroupId);
                return (default, MicrosoftSignInFailure.GroupMissing);
            }

            try
            {
                var userId = Options.FindIdentityAsync == null
                    ? await FindByMailAsync(request, claims)
                    : await Options.FindIdentityAsync(request, claims);
                if (userId == Guid.Empty)
                {
                    _logger.LogWarning("{Person} is refused: not a user of the app", person);
                    return (default, MicrosoftSignInFailure.UserNotFound);
                }

                await OnUserFoundAsync(request.HttpContext, userId, claims);
                _logger.LogInformation("User {UserId} signed in with Microsoft as {Person}", userId, person);
                return (userId, null);
            }
            catch (Exception exception) when (!request.HttpContext.RequestAborted.IsCancellationRequested)
            {
                _logger.LogError(exception, "The user of {Person} could not be read", person);
                return (default, MicrosoftSignInFailure.UserLookupFailed);
            }
        }

        /// <summary>
        /// Asks the app for the user with the mail address of the token. The sign-in name of the tenant is tried too,
        /// since an account without a mailbox has no mail address. An app can compare with case, so the address is
        /// tried in lower case as well.
        /// </summary>
        private static async Task<Guid> FindByMailAsync(OnCallbackRequest request, IReadOnlyCollection<Claim> claims)
        {
            var addresses = new[] { "email", "preferred_username" }
                .Select(type => claims.FirstOrDefault(c => c.Type == type)?.Value?.Trim())
                .Where(address => address?.Contains('@') == true)
                .SelectMany(address => new[] { address, address.ToLowerInvariant() })
                .Distinct();

            foreach (var address in addresses)
            {
                var userId = await request.Options.FindIdentity(new UserDiscoveryRequest
                {
                    Email = address,
                    HttpContext = request.HttpContext,
                    ServiceProvider = request.HttpContext.RequestServices,
                });
                if (userId is { } found && found != Guid.Empty)
                    return found;
            }

            return Guid.Empty;
        }
    }
}
