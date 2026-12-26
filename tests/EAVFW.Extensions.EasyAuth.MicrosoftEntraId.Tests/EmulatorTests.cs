using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests.Hosting;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests;

/// <summary>A whole sign-in over the network, against the Microsoft tenant emulator in a container.</summary>
[TestClass]
public partial class EmulatorTests
{
    private const string Image = "ghcr.io/pksorensen/microsoft-tenant-emulator:0.8.1";
    private const string Stranger = "77777777-7777-7777-7777-777777777777";

    private static readonly string Container = $"eavfw-entraid-tests-{Guid.NewGuid():N}";
    private static string? authority;

    [ClassInitialize]
    public static async Task StartAsync(TestContext context)
    {
        var seed = JsonSerializer.Serialize(new
        {
            PrimaryDomain = "example.test",
            FakeTenant.TenantId,
            Applications = new[] { new { DisplayName = "App", FakeTenant.ClientId, FakeTenant.ClientSecret } },
            Users = new[]
            {
                new { FakeTenant.ObjectId, DisplayName = "Ada Example", FakeTenant.Email, Roles = Array.Empty<string>() },
                new { ObjectId = Stranger, DisplayName = "Grace Example", Email = "grace@example.test", Roles = Array.Empty<string>() },
            },
        });
        var port = FreePort();
        var (started, output) = await DockerAsync("run", "--rm", "-d", "--name", Container, "-p", $"127.0.0.1:{port}:8080",
            "-e", $"MICROSOFT_TENANT_SEED_JSON={seed}", "-e", $"MICROSOFT_TENANT_PUBLIC_URL=http://localhost:{port}", Image);
        if (!started)
        {
            context.WriteLine(output);
            return;
        }

        using var client = new HttpClient();
        for (var attempt = 0; attempt < 60; attempt++)
        {
            try
            {
                if ((await client.GetAsync($"http://localhost:{port}/healthz")).IsSuccessStatusCode)
                {
                    authority = $"http://localhost:{port}/{FakeTenant.TenantId}/v2.0";
                    return;
                }
            }
            catch (HttpRequestException)
            {
                // It is still starting.
            }

            await Task.Delay(500);
        }

        Assert.Fail("The emulator did not start.");
    }

    /// <summary>On a busy disk docker can take minutes to remove a container. It goes on without us.</summary>
    [ClassCleanup]
    public static Task StopAsync() => Task.WhenAny(DockerAsync("kill", Container), Task.Delay(TimeSpan.FromSeconds(20)));

    [TestMethod]
    public async Task AUserOfTheAppSignsIn()
    {
        await using var app = await StartAppAsync();
        var browser = app.OpenBrowser();

        var answer = await SignInAtEmulatorAsync(await browser.BeginAsync("?redirectUri=%2Forders"), FakeTenant.ObjectId);

        Assert.AreEqual("http://localhost/orders", await browser.AnswerAsync(answer));
        StringAssert.Contains(await browser.UserAsync(), SignInApp.UserId.ToString());
    }

    [TestMethod]
    public async Task AUserOfTheTenantWhoIsNotInTheAppIsRefused()
    {
        await using var app = await StartAppAsync();
        var browser = app.OpenBrowser();

        var answer = await SignInAtEmulatorAsync(await browser.BeginAsync(), Stranger);

        await browser.AssertRefusedAsync(await browser.AnswerAsync(answer), "access_denied", "user_not_found");
    }

    [TestMethod]
    public async Task AWrongSecretIsToldOnTheLoginPage()
    {
        await using var app = await StartAppAsync("wrong");
        var browser = app.OpenBrowser();

        var answer = await SignInAtEmulatorAsync(await browser.BeginAsync(), FakeTenant.ObjectId);

        await browser.AssertRefusedAsync(await browser.AnswerAsync(answer), "server_error", "microsoft_error");
    }

    private static Task<SignInApp> StartAppAsync(string secret = FakeTenant.ClientSecret)
    {
        if (authority == null)
            Assert.Inconclusive($"The container {Image} could not start.");

        return SignInApp.StartAsync(new SignInAppOptions
        {
            Address = "http://localhost",
            PathBase = "",
            Settings = { ["Authority"] = authority, ["ClientId"] = FakeTenant.ClientId, ["ClientSecret"] = secret },
        });
    }

    /// <summary>Chooses a user on the page of the emulator and reads the form it sends to the app.</summary>
    private static async Task<Dictionary<string, string>> SignInAtEmulatorAsync(Uri authorize, string objectId)
    {
        using var client = new HttpClient();
        using var response = await client.PostAsync(authorize, new FormUrlEncodedContent(new Dictionary<string, string> { ["subject"] = objectId }));
        var page = await response.Content.ReadAsStringAsync();
        Assert.IsTrue(response.IsSuccessStatusCode, page);
        return HiddenField().Matches(page).ToDictionary(match => match.Groups[1].Value, match => WebUtility.HtmlDecode(match.Groups[2].Value));
    }

    private static int FreePort()
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static async Task<(bool Succeeded, string Output)> DockerAsync(params string[] arguments)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo("docker", arguments) { RedirectStandardOutput = true, RedirectStandardError = true })!;
            var output = await Task.WhenAll(process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
            await process.WaitForExitAsync();
            return (process.ExitCode == 0, string.Concat(output));
        }
        catch (System.ComponentModel.Win32Exception exception)
        {
            return (false, exception.Message);
        }
    }

    [GeneratedRegex("""<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"[^>]*>""")]
    private static partial Regex HiddenField();
}
