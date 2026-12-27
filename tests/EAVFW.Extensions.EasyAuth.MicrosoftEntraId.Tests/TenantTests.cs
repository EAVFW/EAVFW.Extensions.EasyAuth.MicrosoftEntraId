using EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests.Hosting;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests;

/// <summary>Whose users can sign in when the address is shared by many tenants.</summary>
[TestClass]
public class TenantTests
{
    private const string AnyTenant = $"{FakeTenant.Host}/{{tenantid}}/v2.0";
    private const string Home = "https://app.example.test/app";

    private readonly FakeTenant tenant = new() { Issuer = AnyTenant };

    private static SignInAppOptions Allow(params string[] tenants) => new()
    {
        Settings = tenants.Select((id, index) => (id, index)).ToDictionary(t => $"AllowedTenants:{t.index}", t => (string?)t.id),
    };

    private void AnswerFrom(string tenantId)
    {
        tenant.Claims["tid"] = tenantId;
        tenant.Claims["iss"] = $"{FakeTenant.Host}/{tenantId}/v2.0";
    }

    [TestMethod]
    [DataRow(AnyTenant)]
    [DataRow($"{FakeTenant.Host}/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0")]
    public async Task ASharedAddressNeedsTheTenantsThatAreAllowed(string issuer)
    {
        tenant.Issuer = issuer;
        await using var app = await SignInApp.StartAsync(tenant);
        var browser = app.OpenBrowser();

        await browser.AssertRefusedAsync(await browser.LocationAfterAsync(HttpMethod.Get, SignInApp.Start), "server_error", "not_configured");
        StringAssert.Contains(app.Log.Text, "AllowedTenants");
    }

    [TestMethod]
    public async Task AnAllowedTenantSignsIn()
    {
        AnswerFrom(FakeTenant.OtherTenantId);
        await using var app = await SignInApp.StartAsync(tenant, Allow(FakeTenant.TenantId, FakeTenant.OtherTenantId));

        Assert.AreEqual(Home, await app.OpenBrowser().SignInAsync(tenant));
    }

    [TestMethod]
    public async Task AnotherTenantWithTheMailAddressOfAUserIsRefused()
    {
        AnswerFrom(FakeTenant.OtherTenantId);
        await using var app = await SignInApp.StartAsync(tenant, Allow(FakeTenant.TenantId));
        var browser = app.OpenBrowser();

        await browser.AssertRefusedAsync(await browser.SignInAsync(tenant), "access_denied", "tenant_not_allowed");
    }

    [TestMethod]
    [DataRow(null)]
    [DataRow("not-an-id")]
    [DataRow(FakeTenant.OtherTenantId)]
    public async Task TheTenantAndTheIssuerMustAgree(string? tenantId)
    {
        tenant.Claims["tid"] = tenantId;
        await using var app = await SignInApp.StartAsync(tenant, Allow(FakeTenant.TenantId, FakeTenant.OtherTenantId));
        var browser = app.OpenBrowser();

        await browser.AssertRefusedAsync(await browser.SignInAsync(tenant), "server_error", "token_invalid");
    }

    [TestMethod]
    public async Task AKeyOfAnotherTenantIsRefused()
    {
        tenant.PublishedKeys.Clear();
        tenant.PublishedKeys.Add((tenant.Key, $"{FakeTenant.Host}/{FakeTenant.OtherTenantId}/v2.0"));
        await using var app = await SignInApp.StartAsync(tenant, Allow(FakeTenant.TenantId));
        var browser = app.OpenBrowser();

        await browser.AssertRefusedAsync(await browser.SignInAsync(tenant), "server_error", "token_invalid");
    }

    [TestMethod]
    public async Task AKeyForEveryTenantIsAccepted()
    {
        tenant.PublishedKeys.Clear();
        tenant.PublishedKeys.Add((tenant.Key, AnyTenant));
        await using var app = await SignInApp.StartAsync(tenant, Allow(FakeTenant.TenantId));

        Assert.AreEqual(Home, await app.OpenBrowser().SignInAsync(tenant));
    }

    [TestMethod]
    public async Task ASingleTenantCanBeInTheListToo()
    {
        tenant.Issuer = $"{FakeTenant.Host}/{FakeTenant.TenantId}/v2.0";
        await using var app = await SignInApp.StartAsync(tenant, Allow(FakeTenant.TenantId.ToUpperInvariant()));

        Assert.AreEqual(Home, await app.OpenBrowser().SignInAsync(tenant));
    }
}
