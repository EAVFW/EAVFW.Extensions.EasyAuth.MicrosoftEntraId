using System.Security.Claims;
using EAVFramework;
using EAVFramework.Configuration;
using EAVFramework.Endpoints;
using EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests.Hosting;
using EAVFW.Extensions.SecurityModel;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Newtonsoft.Json.Linq;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests;

/// <summary>Groups in Entra decide who comes in, and which security groups a user is in.</summary>
[TestClass]
public class GroupTests
{
    private const string Home = "https://app.example.test/app";
    private const string Sales = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    private const string Support = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

    private readonly FakeTenant tenant = new();
    private readonly SqliteConnection connection = new("Data Source=:memory:");

    [TestInitialize]
    public void Open() => connection.Open();

    [TestCleanup]
    public void Close() => connection.Dispose();

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task AUserMustBeInTheGroupOfTheApp(bool isMember)
    {
        tenant.Claims["groups"] = new[] { isMember ? Sales : Support };
        await using var app = await SignInApp.StartAsync(tenant, new() { Settings = { ["GroupId"] = Sales } });
        var browser = app.OpenBrowser();

        var location = await browser.SignInAsync(tenant);

        if (isMember)
            Assert.AreEqual(Home, location);
        else
            await browser.AssertRefusedAsync(location, "access_denied", "user_access_group_missing");
    }

    [TestMethod]
    public async Task TheGroupsOfTheUserFollowEntra()
    {
        await using var app = await StartAsync(new() { ["AccessGroups:Sales"] = Sales, ["AccessGroups:Support"] = Support });

        tenant.Claims["groups"] = new[] { Sales, "not-an-id" };
        Assert.AreEqual(Home, await app.OpenBrowser().SignInAsync(tenant));
        CollectionAssert.AreEqual(new[] { "Local", "Sales" }, await GroupsAsync(app));

        tenant.Claims["groups"] = new[] { Support };
        Assert.AreEqual(Home, await app.OpenBrowser().SignInAsync(tenant));
        CollectionAssert.AreEqual(new[] { "Local", "Support" }, await GroupsAsync(app));
    }

    [TestMethod]
    public async Task AGroupThatIsInTheAppIsLinked()
    {
        tenant.Claims["groups"] = new[] { Sales };
        await using var app = await StartAsync(new() { ["AccessGroups:Local"] = Sales });

        Assert.AreEqual(Home, await app.OpenBrowser().SignInAsync(tenant));

        await using var scope = app.Services.CreateAsyncScope();
        var group = await scope.ServiceProvider.GetRequiredService<DynamicContext>().Set<Group>().SingleAsync();
        Assert.AreEqual(Guid.Parse(Sales), group.EntraIdGroupId);
    }

    [TestMethod]
    public async Task NothingIsWrittenWithoutGroupsToFollow()
    {
        tenant.Claims["groups"] = new[] { Sales };
        await using var app = await StartAsync([]);

        Assert.AreEqual(Home, await app.OpenBrowser().SignInAsync(tenant));
        CollectionAssert.AreEqual(new[] { "Local" }, await GroupsAsync(app));
    }

    [TestMethod]
    public async Task AGroupIdThatIsNoIdIsToldOnTheLoginPage()
    {
        await using var app = await StartAsync(new() { ["AccessGroups:Sales"] = "sales" });
        var browser = app.OpenBrowser();

        await browser.AssertRefusedAsync(await browser.SignInAsync(tenant), "server_error", "user_validation_failed");
    }

    /// <summary>The app has a user in the group Local, which does not follow Entra.</summary>
    private async Task<SignInApp> StartAsync(Dictionary<string, string?> settings)
    {
        var app = await SignInApp.StartAsync(tenant, new()
        {
            Settings = settings,
            Register = builder => builder.AddMicrosoftSignIn<DynamicContext, User, Group, Member>(),
            Services = services => AddTables(services, connection),
        });

        await using var scope = app.Services.CreateAsyncScope();
        var context = scope.ServiceProvider.GetRequiredService<DynamicContext>();
        await context.Database.EnsureCreatedAsync();
        var local = new Group { Id = Guid.NewGuid(), Name = "Local" };
        context.Add(local);
        context.Add(new Member { Id = Guid.NewGuid(), IdentityId = SignInApp.UserId, SecurityGroupId = local.Id });
        await context.SaveChangesAsync();
        return app;
    }

    /// <summary>The tables of the security groups in an empty database of their own.</summary>
    public static void AddTables(IServiceCollection services)
    {
        var connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        AddTables(services, connection);
        using var context = new GroupContext(Options(connection), Microsoft.Extensions.Options.Options.Create(new DynamicContextOptions()), null!, null!);
        context.Database.EnsureCreated();
    }

    private static void AddTables(IServiceCollection services, SqliteConnection connection)
    {
        services.Configure<DynamicContextOptions>(options => options.Manifests = [JToken.Parse("""{"version":"1.0.0","entities":{}}""")]);
        services.Configure<EAVFrameworkOptions>(options => options.SystemAdministratorIdentity =
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", Guid.NewGuid().ToString())], "system")));
        services.AddSingleton(Options(connection));
        services.AddScoped<DynamicContext, GroupContext>();
    }

    private static DbContextOptions<DynamicContext> Options(SqliteConnection connection) =>
        new DbContextOptionsBuilder<DynamicContext>().UseSqlite(connection).Options;

    private static async Task<string[]> GroupsAsync(SignInApp app)
    {
        await using var scope = app.Services.CreateAsyncScope();
        var context = scope.ServiceProvider.GetRequiredService<DynamicContext>();
        return await context.Set<Member>()
            .Where(member => member.IdentityId == SignInApp.UserId)
            .Join(context.Set<Group>(), member => member.SecurityGroupId, group => group.Id, (_, group) => group.Name)
            .OrderBy(name => name)
            .ToArrayAsync();
    }

    public class User : DynamicEntity, IIdentity
    {
        public Guid Id { get; set; }
    }

    public class Group : DynamicEntity, IEntraIDSecurityGroup
    {
        public Guid Id { get; set; }
        public string Name { get; set; } = "";
        public Guid? EntraIdGroupId { get; set; }
    }

    public class Member : DynamicEntity, ISecurityGroupMember
    {
        public Guid Id { get; set; }
        public Guid? IdentityId { get; set; }
        public Guid? SecurityGroupId { get; set; }
    }

    /// <summary>Tables from the classes above, in place of a manifest.</summary>
    private sealed class GroupContext(
        DbContextOptions<DynamicContext> options, IOptions<DynamicContextOptions> model, IMigrationManager migrations, ILogger<DynamicContext> logger)
        : DynamicContext(options, model, migrations, logger)
    {
        protected override void OnConfiguring(DbContextOptionsBuilder optionsBuilder) { }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<User>();
            modelBuilder.Entity<Group>();
            modelBuilder.Entity<Member>();
        }
    }
}
