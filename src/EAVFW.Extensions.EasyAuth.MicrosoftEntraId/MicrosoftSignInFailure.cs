using EAVFramework.Authentication;
using System;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId
{
    /// <summary>
    /// Why a sign-in failed. The login page gets the three values as error, error_subcode and error_message. The
    /// details are in the log of the app.
    /// </summary>
    internal sealed record MicrosoftSignInFailure(string Code, string SubCode, string Message)
    {
        private const string Denied = "access_denied";
        private const string ServerError = "server_error";

        public static readonly MicrosoftSignInFailure NotConfigured = new(ServerError, "not_configured", "Microsoft sign-in is not set up in this app.");
        public static readonly MicrosoftSignInFailure Unavailable = new("temporarily_unavailable", "microsoft_unavailable", "Microsoft could not be reached. Try again in a moment.");
        public static readonly MicrosoftSignInFailure Expired = new("invalid_request", "sign_in_expired", "The sign-in took too long or was started in another browser. Try again.");
        public static readonly MicrosoftSignInFailure Cancelled = new(Denied, "cancelled", "The sign-in was cancelled.");
        public static readonly MicrosoftSignInFailure NotAssigned = new(Denied, "not_assigned", "Your organization has not given you access to this app. Ask your administrator.");
        public static readonly MicrosoftSignInFailure Refused = new(ServerError, "microsoft_error", "Microsoft could not sign you in. Try again, or ask your administrator.");
        public static readonly MicrosoftSignInFailure TokenInvalid = new(ServerError, "token_invalid", "The answer from Microsoft could not be verified. Try again.");
        public static readonly MicrosoftSignInFailure TenantNotAllowed = new(Denied, "tenant_not_allowed", "Your organization does not have access to this app.");
        public static readonly MicrosoftSignInFailure GroupMissing = new(Denied, "user_access_group_missing", "You are not in the group that has access to this app. Ask your administrator.");
        public static readonly MicrosoftSignInFailure UserNotFound = new(Denied, "user_not_found", "You are not a user of this app. Ask an administrator to add you.");
        public static readonly MicrosoftSignInFailure UserLookupFailed = new(ServerError, "user_validation_failed", "Something went wrong when you were signed in. Try again.");

        /// <summary>Reads an error that Microsoft sends instead of a code.</summary>
        public static MicrosoftSignInFailure FromMicrosoft(string error, string subCode, string description)
        {
            // AADSTS50105: the app demands assignment, and this user has none.
            if (description.Contains("AADSTS50105", StringComparison.Ordinal))
                return NotAssigned;

            // AADSTS65004: the user said no to the permissions.
            return error == Denied && (subCode == "cancel" || description.Contains("AADSTS65004", StringComparison.Ordinal) || !description.Contains("AADSTS", StringComparison.Ordinal))
                ? Cancelled
                : Refused;
        }

        public OnAuthenticateResult ToStartResult() => new() { ErrorCode = Code, ErrorSubCode = SubCode, ErrorMessage = Message };

        public OnCallBackResult ToCallbackResult() => new() { ErrorCode = Code, ErrorSubCode = SubCode, ErrorMessage = Message };
    }
}
