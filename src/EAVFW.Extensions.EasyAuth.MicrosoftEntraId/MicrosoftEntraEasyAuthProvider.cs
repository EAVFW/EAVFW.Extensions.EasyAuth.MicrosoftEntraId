using EAVFramework;
using EAVFramework.Configuration;
using EAVFramework.Endpoints;
using EAVFW.Extensions.SecurityModel;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Claims;
using System.Threading.Tasks;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId
{
    /// <summary>
    /// The Microsoft sign-in, and the security groups of the user follow the groups in Entra. A security group follows
    /// when its EntraIdGroupId is set, by hand or from the AccessGroups in the settings.
    /// </summary>
    public class MicrosoftEntraEasyAuthProvider<TContext,TSecurityGroup, TSecurityGroupMember,TIdentity> : MicrosoftSignInProvider
        where TContext : DynamicContext
        where TSecurityGroup : DynamicEntity, IEntraIDSecurityGroup,new()
        where TSecurityGroupMember : DynamicEntity, ISecurityGroupMember, new()
        where TIdentity : DynamicEntity, IIdentity
    {
        private readonly IOptions<MicrosoftEntraIdEasyAuthOptions> _options;
        private readonly IOptions<EAVFrameworkOptions> _frameworkOptions;
        private readonly ILogger _logger;

        public MicrosoftEntraEasyAuthProvider() { }

        [ActivatorUtilitiesConstructor]
        public MicrosoftEntraEasyAuthProvider(
            IOptions<MicrosoftEntraIdEasyAuthOptions> options,
            IOptions<EAVFrameworkOptions> frameworkOptions,
            ILoggerFactory loggerFactory,
            IHttpClientFactory clientFactory) : base(options, loggerFactory, clientFactory)
        {
            _options = options;
            _frameworkOptions = frameworkOptions;
            _logger = Logger;
        }

        protected override async Task OnUserFoundAsync(HttpContext context, Guid userId, IReadOnlyCollection<Claim> claims)
        {
            var db = context.RequestServices.GetRequiredService<EAVDBContext<DynamicContext>>();

            if (!_options.Value.AccessGroups.Any(kv => !string.IsNullOrEmpty(kv.Value)) &&
                !await db.Set<TSecurityGroup>().AnyAsync(sg => sg.EntraIdGroupId != null))
            {
                _logger.LogDebug("No security group follows a group in Entra");
                return;
            }

            // Microsoft leaves the groups out for a user in very many of them.
            if (claims.Any(c => c.Type is "hasgroups" or "_claim_names"))
                _logger.LogWarning("User {UserId} is in too many groups for the token. Let the app registration send only the groups assigned to the app", userId);

            var groupIds = claims
                .Where(c => c.Type == "groups")
                .Select(c => Guid.TryParse(c.Value, out var id) ? id : default)
                .Where(id => id != default)
                .ToList();

            await SyncUserGroup(userId, groupIds, db);
        }

        private async Task SyncUserGroup(Guid identityId, List<Guid> groupIds, EAVDBContext<DynamicContext> db)
        {
            _logger.LogDebug("Starting SyncUserGroup for user {0} with {1} groups", identityId, groupIds.Count);
            
            // Log the groups the user is in
            foreach (var groupId in groupIds)
            {
                _logger.LogDebug("User has Entra ID group: {0}", groupId);
            }

            // Fetch all security group members for user
            var groupMembersQuery = db.Set<TSecurityGroupMember>()
                .Where(sgm => sgm.IdentityId == identityId);
            // Fetch in memory
            var groupMembersDict = await groupMembersQuery.ToDictionaryAsync(sgm => sgm.Id);
            _logger.LogDebug("Found {0} existing security group memberships for user", groupMembersDict.Count);

            await EnsureAccessGroupsCreated(db);

            // Fetch all security groups
            var groupsQuery = db.Set<TSecurityGroup>()
                .Where(sg => groupMembersQuery.Any(sgm => sgm.SecurityGroupId == sg.Id) ||
                             (sg.EntraIdGroupId != null && groupIds.Contains(sg.EntraIdGroupId.Value)));
            
            _logger.LogDebug("Querying security groups with SQL: {0}", groupsQuery.ToQueryString());
            
            var groupsDict = await groupsQuery.ToDictionaryAsync(sg => sg.Id);
            _logger.LogDebug("Found {0} relevant security groups", groupsDict.Count);

            // Log the groups fetched
            foreach (var group in groupsDict.Values)
            {
                _logger.LogDebug("Security group: {0}, Name: {1}, EntraIdGroupId: {2}", 
                    group.Id, group.Name, group.EntraIdGroupId);
            }

            // Fetch specific security group and group members
            var sgGroupSpecific = groupsDict.Values
                .Where(sg => sg.EntraIdGroupId != null && groupIds.Contains(sg.EntraIdGroupId.Value))
                .ToDictionary(sg => sg.Id);
            
            _logger.LogDebug("Found {0} matching security groups with EntraId", sgGroupSpecific.Count);

            var sgmGroupSpecific = groupMembersDict.Values
                .Where(sgm => sgm.SecurityGroupId != null && sgGroupSpecific.ContainsKey((Guid)sgm.SecurityGroupId))
                .ToList();
            
            _logger.LogDebug("User is already a member of {0} matching security groups", sgmGroupSpecific.Count);

            // Check if member group exists else add it
            bool isDirty = false;
            foreach (var sg in sgGroupSpecific.Values)
            {
                if (!sgmGroupSpecific.Any(sgm => sgm.SecurityGroupId == sg.Id))
                {
                    _logger.LogDebug("Adding user to security group: {0}, Name: {1}, EntraIdGroupId: {2}", 
                        sg.Id, sg.Name, sg.EntraIdGroupId);
                    
                    var sgm = new TSecurityGroupMember();
                    sgm.IdentityId = identityId;
                    sgm.SecurityGroupId = sg.Id;
                    db.Add(sgm);

                    isDirty = true;
                }
            }

            // Fetch expired group members by comparing the "historical" group members with that of the current based on the group ids
            var expiredGroupMembers = groupMembersDict.Values.Where(sgm =>
                                            !sgmGroupSpecific.Any(x => x.Id == sgm.Id) &&
                                            sgm.SecurityGroupId != null &&
                                            groupsDict.ContainsKey((Guid)sgm.SecurityGroupId) && 
                                            groupsDict[(Guid)sgm.SecurityGroupId].EntraIdGroupId != null)
                                     .ToList();
            
            _logger.LogDebug("Found {0} expired group memberships to remove", expiredGroupMembers.Count);
            
            foreach (var sgm in expiredGroupMembers)
            {
                var sg = groupsDict[(Guid)sgm.SecurityGroupId];
                _logger.LogDebug("Removing user from security group: {0}, Name: {1}, EntraIdGroupId: {2}", 
                    sg.Id, sg.Name, sg.EntraIdGroupId);
                
                db.Entry(sgm).State = EntityState.Deleted;
                isDirty = true;
            }

            if (isDirty)
            {
                _logger.LogDebug("Changes detected, saving changes to database");
                var result=  await db.SaveChangesAsync(_frameworkOptions.Value.SystemAdministratorIdentity);
                if (result?.Errors.Any() ?? false)
                {
                    _logger.LogError("Error saving group membership changes: {0}", string.Join(", ", result.Errors.Select(e => e.Error)));
                    throw new Exception("Error saving group membership changes: " + string.Join(", ", result.Errors.Select(e => e.Error)));
                }
            }
            else
            {
                _logger.LogDebug("No changes to user group memberships needed");
            }
        }

        private async Task EnsureAccessGroupsCreated(EAVDBContext<DynamicContext> db)
        {
            _logger.LogDebug("Ensuring access groups are created. Configured groups: {0}", 
                _options.Value.AccessGroups.Count(kv => !string.IsNullOrEmpty(kv.Value)));
                
            var groups = _options.Value.AccessGroups
                .Where(kv => !string.IsNullOrEmpty(kv.Value))
                .Select(c => c.Key)
                .ToArray();
                
            var existingGroups = await db.Set<TSecurityGroup>()
                .Where(g => groups.Contains(g.Name))
                .ToListAsync();
                
            _logger.LogDebug("Found {0} existing groups out of {1} configured", 
                existingGroups.Count, groups.Length);
                
            var missingGroups = groups.Except(existingGroups.Select(g => g.Name)).ToArray();
            
            foreach (var missingGroup in missingGroups)
            {
                _logger.LogDebug("Creating missing security group: {0} with EntraId: {1}", 
                    missingGroup, _options.Value.AccessGroups[missingGroup]);
                    
                var group = new TSecurityGroup();
                group.Name = missingGroup;
                group.EntraIdGroupId = Guid.Parse(_options.Value.AccessGroups[missingGroup]);
                db.Add(group);

                existingGroups.Add(group);
            }
            
            var changed = missingGroups.Length > 0;
            foreach (var group in existingGroups)
            {
                if (!group.EntraIdGroupId.HasValue)
                {
                    _logger.LogDebug("Updating existing security group: {0} with EntraId: {1}", 
                        group.Name, _options.Value.AccessGroups[group.Name]);
                        
                    group.EntraIdGroupId = Guid.Parse(_options.Value.AccessGroups[group.Name]);
                    changed = true;
                }
            }
            
            if (changed)
            {
                _logger.LogDebug("Saving security group changes");
                await db.SaveChangesAsync(_frameworkOptions.Value.SystemAdministratorIdentity);
            }
        }
    }
}
