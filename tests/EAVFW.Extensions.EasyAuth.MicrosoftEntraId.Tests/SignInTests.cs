using System.Net;
using EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests.Hosting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests;

/// <summary>The way of a user through the sign-in, and the ways it can stop.</summary>
[TestClass]
public class SignInTests
{
    private const string Home = "https://app.example.test/app";

    private readonly FakeTenant tenant = new();

    [TestMethod]
    public async Task TheBrowserIsSentToMicrosoft()
    {
        await using var app = await SignInApp.StartAsync(tenant, new() { Settings = { ["Prompt"] = "select_account" } });
        var browser = app.OpenBrowser();

        var address = await browser.BeginAsync("?email=ada%40example.test");
        var query = QueryHelpers.ParseQuery(address.Query).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());

        Assert.AreEqual($"{FakeTenant.Host}/{FakeTenant.TenantId}/oauth2/v2.0/authorize", address.GetLeftPart(UriPartial.Path));
        Assert.AreEqual(FakeTenant.ClientId, query["client_id"]);
        Assert.AreEqual("code", query["response_type"]);
        Assert.AreEqual("form_post", query["response_mode"]);
        Assert.AreEqual("openid email profile", query["scope"]);
        Assert.AreEqual("S256", query["code_challenge_method"]);
        Assert.AreEqual("ada@example.test", query["login_hint"]);
        Assert.AreEqual("select_account", query["prompt"]);
        Assert.AreEqual("https://app.example.test/app/.auth/login/MicrosoftEntraId/callback", query["redirect_uri"]);
        Assert.IsTrue(new[] { query["state"], query["nonce"], query["code_challenge"] }.Distinct().All(value => value.Length == 43));

        var cookie = browser.LastCookies.Single();
        foreach (var part in new[] { "secure", "httponly", "samesite=none", "path=/app/.auth/login/MicrosoftEntraId/callback", "max-age=900" })
            StringAssert.Contains(cookie, part);
        Assert.IsFalse(cookie.Contains(query["nonce"]));
    }

    [TestMethod]
    [DataRow("ada@example.test", null)]
    [DataRow("Ada@Example.test", null)]
    [DataRow(null, "ada@example.test")]
    [DataRow("ada@other.example.test", "Ada@example.test")]
    public async Task AUserIsFoundByTheAddressesOfTheToken(string? email, string? userName)
    {
        tenant.Claims["email"] = email;
        tenant.Claims["preferred_username"] = userName;
        await using var app = await SignInApp.StartAsync(tenant);
        var browser = app.OpenBrowser();

        Assert.AreEqual(Home, await browser.SignInAsync(tenant));
        StringAssert.Contains(await browser.UserAsync(), SignInApp.UserId.ToString());
    }

    [TestMethod]
    [DataRow("grace@example.test")]
    [DataRow("")]
    [DataRow(null)]
    public async Task APersonWhoIsNotAUserIsRefused(string? email)
    {
        tenant.Claims["email"] = email;
        tenant.Claims["preferred_username"] = null;
        await using var app = await SignInApp.StartAsync(tenant, new() { Users = { [""] = Guid.NewGuid(), ["grace@example.test"] = Guid.Empty } });
        var browser = app.OpenBrowser();

        await browser.AssertRefusedAsync(await browser.SignInAsync(tenant), "access_denied", "user_not_found");
    }

    [TestMethod]
    public async Task AnotherBrowserCannotFinishTheSignIn()
    {
        await using var app = await SignInApp.StartAsync(tenant);
        var answer = tenant.SignIn(await app.OpenBrowser().BeginAsync());
        var other = app.OpenBrowser();
        await other.BeginAsync();

        await other.AssertRefusedAsync(await other.AnswerAsync(answer), "invalid_request", "sign_in_expired");
    }

    [TestMethod]
    public async Task AnAnswerCanBeUsedOnce()
    {
        await using var app = await SignInApp.StartAsync(tenant);
        var browser = app.OpenBrowser();
        var answer = tenant.SignIn(await browser.BeginAsync());
        await browser.LocationAfterAsync(HttpMethod.Post, SignInApp.Callback, answer);

        await browser.AssertRefusedAsync(await browser.AnswerAsync(answer), "invalid_request", "sign_in_expired");
    }

    [TestMethod]
    [DataRow(null)]
    [DataRow("")]
    [DataRow("short")]
    [DataRow("same-start")]
    [DataRow("a;b=c, d\r\nSet-Cookie: x=y aaaaaaaaaaaaaaaaaa")]
    public async Task AWrongStateIsRefused(string? state)
    {
        await using var app = await SignInApp.StartAsync(tenant);
        var browser = app.OpenBrowser();
        var answer = tenant.SignIn(await browser.BeginAsync());
        if (state == null)
            answer.Remove("state");
        else
            answer["state"] = state == "same-start" ? answer["state"][..16] + new string('a', 27) : state;

        await browser.AssertRefusedAsync(await browser.AnswerAsync(answer), "invalid_request", "sign_in_expired");
    }

    [TestMethod]
    public async Task TwoTabsCanSignInAtTheSameTime()
    {
        await using var app = await SignInApp.StartAsync(tenant);
        var browser = app.OpenBrowser();
        var first = tenant.SignIn(await browser.BeginAsync("?redirectUri=%2Fapp%2Ffirst"));
        var second = tenant.SignIn(await browser.BeginAsync("?redirectUri=%2Fapp%2Fsecond"));

        Assert.AreEqual($"{Home}/first", await browser.AnswerAsync(first));
        Assert.AreEqual($"{Home}/second", await browser.AnswerAsync(second));
    }

    [TestMethod]
    public async Task ACodeFromAnotherSignInIsRefused()
    {
        await using var app = await SignInApp.StartAsync(tenant);
        var stolen = tenant.SignIn(await app.OpenBrowser().BeginAsync());
        var browser = app.OpenBrowser();
        var answer = tenant.SignIn(await browser.BeginAsync());
        answer["code"] = stolen["code"];

        await browser.AssertRefusedAsync(await browser.AnswerAsync(answer), "server_error", "microsoft_error");
    }

    [TestMethod]
    [DataRow("access_denied", "cancel", "", "access_denied", "cancelled")]
    [DataRow("access_denied", "", "AADSTS65004: User declined to consent", "access_denied", "cancelled")]
    [DataRow("access_denied", "", "AADSTS50105: not assigned to a role", "access_denied", "not_assigned")]
    [DataRow("invalid_client", "", "AADSTS7000218: secret-looking detail", "server_error", "microsoft_error")]
    public async Task AnErrorFromMicrosoftIsToldOnTheLoginPage(string error, string subCode, string description, string expected, string expectedSubCode)
    {
        await using var app = await SignInApp.StartAsync(tenant);
        var browser = app.OpenBrowser();
        var state = tenant.SignIn(await browser.BeginAsync())["state"];

        var location = await browser.AnswerAsync(new Dictionary<string, string>
        {
            ["error"] = error, ["error_subcode"] = subCode, ["error_description"] = description, ["state"] = state,
        });

        await browser.AssertRefusedAsync(location, expected, expectedSubCode);
        Assert.IsFalse(location.Contains("AADSTS"));
        StringAssert.Contains(app.Log.Text, error);
    }

    [TestMethod]
    [DataRow("token", HttpStatusCode.InternalServerError, "microsoft_error")]
    [DataRow("token", null, "microsoft_error")]
    [DataRow("openid-configuration", null, "microsoft_unavailable")]
    public async Task ATenantThatDoesNotAnswerIsToldOnTheLoginPage(string document, HttpStatusCode? status, string subCode)
    {
        tenant.Intercept = request => !request.RequestUri!.AbsolutePath.EndsWith(document) ? null
            : status is { } code ? new HttpResponseMessage(code) : throw new HttpRequestException("No network");
        await using var app = await SignInApp.StartAsync(tenant);
        var browser = app.OpenBrowser();

        var location = await browser.LocationAfterAsync(HttpMethod.Get, SignInApp.Start);
        if (!location.Contains("/account/login"))
            location = await browser.AnswerAsync(tenant.SignIn(new Uri(location)));

        await browser.AssertRefusedAsync(location, subCode == "microsoft_error" ? "server_error" : "temporarily_unavailable", subCode);
    }

    [TestMethod]
    [DataRow("ClientId")]
    [DataRow("Authority")]
    public async Task AnAppWithoutTheSettingsStartsAndTellsSo(string setting)
    {
        await using var app = await SignInApp.StartAsync(tenant, new() { Settings = { [setting] = null } });
        var browser = app.OpenBrowser();

        await browser.AssertRefusedAsync(await browser.LocationAfterAsync(HttpMethod.Get, SignInApp.Start), "server_error", "not_configured");
        StringAssert.Contains(app.Log.Text, "EAVEasyAuth:MicrosoftEntraId:ClientId");
    }

    [TestMethod]
    public async Task AnAnswerThatIsNoFormIsRefused()
    {
        await using var app = await SignInApp.StartAsync(tenant);
        var browser = app.OpenBrowser();

        await browser.AssertRefusedAsync(await browser.LocationAfterAsync(HttpMethod.Post, SignInApp.Callback), "invalid_request", "sign_in_expired");
    }

    [TestMethod]
    [DataRow("%2Fapp%2Forders%3Fid%3D1", "https://app.example.test/app/orders?id=1")]
    [DataRow("https%3A%2F%2Fapp.example.test%2Fapp%2Forders", "https://app.example.test/app/orders")]
    [DataRow("https%3A%2F%2Fother.example.test%2F", Home)]
    [DataRow("http%3A%2F%2Fapp.example.test%2Fapp", Home)]
    [DataRow("%2F%2Fother.example.test", Home)]
    [DataRow("%2F%5Cother.example.test", Home)]
    [DataRow("javascript%3Aalert(1)", Home)]
    [DataRow("https%3A%2F%2Fapp.example.test%40other.example.test%2F", Home)]
    [DataRow("%2Fapp%2Faccount%2Flogin", Home)]
    public async Task TheUserReturnsToAPageOfTheApp(string redirectUri, string expected)
    {
        await using var app = await SignInApp.StartAsync(tenant);

        Assert.AreEqual(expected, await app.OpenBrowser().SignInAsync(tenant, $"?redirectUri={redirectUri}"));
    }

    [TestMethod]
    public async Task SignOutEndsTheSessionOfTheApp()
    {
        await using var app = await SignInApp.StartAsync(tenant);
        var browser = app.OpenBrowser();
        await browser.SignInAsync(tenant);
        Assert.IsNotNull(await browser.UserAsync());

        using var response = await browser.SendAsync(HttpMethod.Get, "/.auth/logout?post_logout_redirect_uri=/app/");

        Assert.IsNull(await browser.UserAsync());
    }

    [TestMethod]
    public async Task TheAddressBehindAProxyIsTheOneOfTheUser()
    {
        await using var app = await SignInApp.StartAsync(tenant, new() { Address = "http://10.0.0.5:8080" });
        var browser = app.OpenBrowser();
        browser.Headers["X-Forwarded-Proto"] = "https";
        browser.Headers["X-Forwarded-Host"] = "crm.example.test";

        var address = await browser.BeginAsync("?redirectUri=https%3A%2F%2Fcrm.example.test%2Fapp%2Forders");

        Assert.AreEqual("https://crm.example.test/app/.auth/login/MicrosoftEntraId/callback",
            QueryHelpers.ParseQuery(address.Query)["redirect_uri"].ToString());
        StringAssert.Contains(browser.LastCookies.Single(), "secure");
    }
}
