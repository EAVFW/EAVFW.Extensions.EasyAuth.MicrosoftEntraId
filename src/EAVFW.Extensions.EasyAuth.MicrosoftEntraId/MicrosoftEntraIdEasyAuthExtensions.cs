using EAVFramework;
using EAVFramework.Configuration;
using EAVFramework.Endpoints;
using EAVFramework.Extensions;
using EAVFW.Extensions.SecurityModel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId
{
    public class GroupMatcherService<TSecurityGroup>
        where TSecurityGroup : DynamicEntity, IEntraIDSecurityGroup
    {

    }

    public static class MicrosoftEntraIdEasyAuthExtensions
    {
        /// <summary>
        /// Adds sign-in with Microsoft for the users the app already has. The user is found by the mail address of
        /// the token with the FindIdentity of the app. The settings are read from EAVEasyAuth:MicrosoftEntraId.
        /// </summary>
        public static AuthenticatedEAVFrameworkBuilder AddMicrosoftSignIn(
            this AuthenticatedEAVFrameworkBuilder builder,
            Action<MicrosoftEntraIdEasyAuthOptions> configure = null) =>
            builder.AddProvider<MicrosoftSignInProvider>(configure);

        /// <summary>
        /// As <see cref="AddMicrosoftSignIn(AuthenticatedEAVFrameworkBuilder, Action{MicrosoftEntraIdEasyAuthOptions})"/>,
        /// and the security groups of the user follow the groups in Entra at every sign-in.
        /// </summary>
        public static AuthenticatedEAVFrameworkBuilder AddMicrosoftSignIn<TContext, TIdentity, TSecurityGroup, TSecurityGroupMember>(
            this AuthenticatedEAVFrameworkBuilder builder,
            Action<MicrosoftEntraIdEasyAuthOptions> configure = null)
            where TContext : DynamicContext
            where TIdentity : DynamicEntity, IIdentity
            where TSecurityGroup : DynamicEntity, IEntraIDSecurityGroup, new()
            where TSecurityGroupMember : DynamicEntity, ISecurityGroupMember, new()
        {
            builder.Services.AddScoped<GroupMatcherService<TSecurityGroup>>();
            return builder.AddProvider<MicrosoftEntraEasyAuthProvider<TContext, TSecurityGroup, TSecurityGroupMember, TIdentity>>(configure);
        }

        public static AuthenticatedEAVFrameworkBuilder AddMicrosoftEntraIdEasyAuth<TContext, TIdentity, TSecurityGroup, TSecurityGroupMemeber>(
            this AuthenticatedEAVFrameworkBuilder builder,
            Func<OnCallbackRequest, IEnumerable<Claim>, Task<Guid>> findIdentityAsync,
            Func<HttpContext, string> getMicrosoftAuthorizationUrl, Func<HttpContext, string> getMicrosoftTokenEndpoint)
            where TContext : DynamicContext
            where TIdentity : DynamicEntity, IIdentity
            where TSecurityGroup : DynamicEntity, IEntraIDSecurityGroup, new()
            where TSecurityGroupMemeber : DynamicEntity, ISecurityGroupMember, new() =>
            builder.AddMicrosoftSignIn<TContext, TIdentity, TSecurityGroup, TSecurityGroupMemeber>(options =>
            {
                options.FindIdentityAsync = findIdentityAsync;
                options.GetMicrosoftAuthorizationUrl = getMicrosoftAuthorizationUrl;
                options.GetMicrosoftTokenEndpoint = getMicrosoftTokenEndpoint;

                // Apps with this registration could leave out the tenant.
                if (string.IsNullOrWhiteSpace(options.TenantId) && string.IsNullOrWhiteSpace(options.Authority) && getMicrosoftAuthorizationUrl == null)
                {
                    options.TenantId = "common";
                    options.TenantIsAssumed = true;
                }
            });

        public static AuthenticatedEAVFrameworkBuilder AddMicrosoftEntraIdEasyAuth<TContext, TIdentity, TSecurityGroup, TSecurityGroupMemeber>(
            this AuthenticatedEAVFrameworkBuilder builder,
            Func<OnCallbackRequest, IEnumerable<Claim>, Task<Guid>> findIdentityAsync)
            where TContext : DynamicContext
            where TIdentity : DynamicEntity, IIdentity
            where TSecurityGroup : DynamicEntity, IEntraIDSecurityGroup, new()
            where TSecurityGroupMemeber : DynamicEntity, ISecurityGroupMember, new() =>
            builder.AddMicrosoftEntraIdEasyAuth<TContext, TIdentity, TSecurityGroup, TSecurityGroupMemeber>(findIdentityAsync, null, null);

        private static AuthenticatedEAVFrameworkBuilder AddProvider<TProvider>(
            this AuthenticatedEAVFrameworkBuilder builder, Action<MicrosoftEntraIdEasyAuthOptions> configure)
            where TProvider : MicrosoftSignInProvider
        {
            builder.Services.AddDataProtection();
            builder.Services.AddHttpClient(MicrosoftDiscovery.HttpClientName, client => client.Timeout = TimeSpan.FromSeconds(30));
            builder.Services.TryAddSingleton<MicrosoftDiscovery>();

            return builder.AddAuthenticationProvider<TProvider, MicrosoftEntraIdEasyAuthOptions, IConfiguration>((options, configuration) =>
            {
                configuration.GetSection(MicrosoftEntraIdEasyAuthOptions.SectionName).Bind(options);
                configure?.Invoke(options);
            });
        }
    }
}
