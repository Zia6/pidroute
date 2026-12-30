using System.Text.Json;
using PidRoute.Core;
using PidRoute.Core.Routing;

namespace PidRoute;

public sealed partial class MainForm
{
    private void PreviewRuleImpact(string requestId, JsonElement message)
    {
        if (!message.TryGetProperty("revision", out var revision) ||
            revision.ValueKind != JsonValueKind.String || !revision.TryGetGuid(out var expected) ||
            expected != _settings.Revision || !message.TryGetProperty("profileId", out var id) ||
            id.ValueKind != JsonValueKind.String || id.GetString() != _settings.ActiveProfileId)
        {
            SendReply(requestId, new { ok = false, changed = true, state = BuildFullState() });
            return;
        }
        try
        {
            if (!message.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array ||
                rules.Deserialize<List<AppRule>>(JsonOpts) is not { } proposed ||
                proposed.Any(r => r is null || !Enum.IsDefined(r.Action)))
                throw new JsonException();
            var impact = RuleImpact.Preview(_settings, proposed);
            SendReply(requestId, new { ok = true, _settings.Revision, impact });
        }
        catch (RuleFieldFormatException error)
        {
            SendReply(requestId, new { ok = false, invalidField = error.Field, invalidValue = error.InvalidValue });
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or ArgumentException)
        {
            SendReply(requestId, new { ok = false, invalidDraft = true });
        }
    }

    private void HandleRouteChecks(string requestId, string command, JsonElement message)
    {
        if (command == "getRouteChecks")
        {
            SendReply(requestId, new
            {
                ok = true, _settings.Revision, profileId = _settings.ActiveProfileId,
                rows = RouteChecks.Run(_settings)
            });
            return;
        }

        // A background profile switch or rule edit invalidates the result being
        // saved. A stale command must not adopt the newly active route.
        if (_screenshotDir is not null || !message.TryGetProperty("revision", out var revision) ||
            revision.ValueKind != JsonValueKind.String || !revision.TryGetGuid(out var version) ||
            version != _settings.Revision)
        {
            SendReply(requestId, new { ok = false, error = "Stale" });
            return;
        }

        string? error = "Invalid";
        if (command == "addRouteCheck" && message.TryGetProperty("input", out var input))
        {
            try
            {
                if (input.Deserialize<RoutePreviewRequest>(JsonOpts) is { } request)
                    error = CommitProfileChange(copy => RouteChecks.Add(copy, request));
            }
            catch (JsonException) { error = "Invalid"; }
        }
        else if (command == "removeRouteCheck" && message.TryGetProperty("id", out var id) &&
            id.ValueKind == JsonValueKind.String && id.TryGetGuid(out var key))
        {
            error = CommitProfileChange(copy => RouteChecks.Remove(copy, key));
        }

        if (error is not null)
        {
            SendReply(requestId, new { ok = false, error = error is "Duplicate" or "Stale" or "Limit" or
                "Unavailable" or "Invalid" ? error : "SaveError" });
            return;
        }

        // Only local expectations changed. Keep active TCP and UDP sessions intact.
        if (command == "removeRouteCheck")
            SendReply(requestId, new { ok = true, state = BuildFullState(), rows = RouteChecks.Run(_settings) });
        else
            SendReply(requestId, new { ok = true, state = BuildFullState() });
    }
}
