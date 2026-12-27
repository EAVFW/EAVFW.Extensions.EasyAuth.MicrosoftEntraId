using System.Security.Claims;
using EAVFramework;
using EAVFramework.Configuration;
using EAVFramework.Endpoints;
using EAVFramework.Extensions;
using EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests;

/// <summary>Apps that use AddMicrosoftEntraIdEasyAuth keep their code and settings.</summary>
[TestClass]
public class EarlierRegistrationTests
{
    private const string Home = "https://app.example.test/app";

    private readonly FakeTenant tenant = new();

    private static Task<Guid> FindByObjectIdAsync(OnCallbackRequest request, IEnumerable<Claim> claims) =>
        Task.FromResult(claims.Any(claim => claim is { Type: "oid", Value: FakeTenant.ObjectId }) ? SignInApp.UserId : Guid.Empty);

    private Task<SignInApp> StartAsync(
        Dictionary<string, string?> settings,
        Func<OnCallbackRequest, IEnumerable<Claim>, Task<Guid>> find,
        Func<HttpContext, string>? authorize = null,
        Func<HttpContext, string>? token = null) => SignInApp.StartAsync(tenant, new()
        {
            Settings = settings,
            Users = [],
            Services = GroupTests.AddTables,
            Register = builder => builder.AddMicrosoftEntraIdEasyAuth<DynamicContext, GroupTests.User, GroupTests.Group, GroupTests.Member>(find, authorize, token),
        });

    [TestMethod]
    public async Task TheAppFindsTheUserFromTheClaims()
    {
        await using var app = await StartAsync([], FindByObjectIdAsync);
        Assert.AreEqual(Home, await app.OpenBrowser().SignInAsync(tenant));

        tenant.Claims["oid"] = Guid.NewGuid().ToString();
        var browser = app.OpenBrowser();
        await browser.AssertRefusedAsync(await browser.SignInAsync(tenant), "access_denied", "user_not_found");
    }

    [TestMethod]
    public async Task AnErrorInTheAppIsToldOnTheLoginPage()
    {
        await using var app = await StartAsync([], (_, _) => throw new InvalidOperationException("The database is down"));
        var browser = app.OpenBrowser();

        var location = await browser.SignInAsync(tenant);

        await browser.AssertRefusedAsync(location, "server_error", "user_validation_failed");
        Assert.IsFalse(location.Contains("database"));
        StringAssert.Contains(app.Log.Text, "The database is down");
    }

    [TestMethod]
    public async Task TheAddressesOfTheAppAreUsed()
    {
        var asked = new List<string>();
        tenant.Intercept = request =>
        {
            asked.Add(request.RequestUri!.AbsoluteUri);
            return null;
        };
        const string own = $"{FakeTenant.Host}/{FakeTenant.TenantId}/oauth2/v2.0";
        await using var app = await StartAsync(new() { ["Authority"] = null }, FindByObjectIdAsync, _ => $"{own}/authorize?own=1", _ => $"{own}/own/token");
        var browser = app.OpenBrowser();

        var address = await browser.BeginAsync();

        StringAssert.StartsWith(address.AbsoluteUri, $"{own}/authorize?own=1&");
        Assert.AreEqual(Home, await browser.AnswerAsync(tenant.SignIn(address)));
        CollectionAssert.Contains(asked, $"{own}/own/token");
        CollectionAssert.Contains(asked, $"{FakeTenant.Host}/{FakeTenant.TenantId}/v2.0/.well-known/openid-configuration");
    }

    [TestMethod]
    public async Task AnAppWithoutATenantIsWarned()
    {
        var asked = new List<string>();
        tenant.Issuer = $"{FakeTenant.Host}/{{tenantid}}/v2.0";
        tenant.Intercept = request =>
        {
            asked.Add(request.RequestUri!.AbsoluteUri);
            return null;
        };
        await using var app = await StartAsync(new() { ["Authority"] = null }, FindByObjectIdAsync);

        Assert.AreEqual(Home, await app.OpenBrowser().SignInAsync(tenant));

        Assert.AreEqual("https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration", asked[0]);
        StringAssert.Contains(app.Log.Text, "TenantId is not set");
    }
}
