using System.Text.Json;
using PidRoute.Core;
using PidRoute.Core.Routing;

namespace PidRoute;

public sealed partial class MainForm
{
    private readonly RuleEditHistory _ruleEdits = new();

    private void HandleRuleEdit(string requestId, string command, JsonElement message)
    {
        if (!message.TryGetProperty("revision", out var revision) ||
            revision.ValueKind != JsonValueKind.String || !revision.TryGetGuid(out var expected) ||
            !message.TryGetProperty("profileId", out var id) || id.ValueKind != JsonValueKind.String ||
            !RuleEditHistory.IsCurrent(_settings, expected, id.GetString()) ||
            (_screenshotDir is not null && !_demoMode && command != "previewRuleImpact"))
        {
            SendReply(requestId, new { ok = false, changed = true, state = _demoMode ? BuildDemoFullState() : BuildFullState() });
            return;
        }

        RuleEditResult result;
        try
        {
            if (command == "undoRules")
            {
                result = _ruleEdits.Undo(_settings, _settingsStore, expected, id.GetString());
            }
            else
            {
                if (!message.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array ||
                    rules.Deserialize<List<AppRule>>(JsonOpts) is not { } proposed ||
                    proposed.Any(r => r is null || !Enum.IsDefined(r.Action) || !Enum.IsDefined(r.Transport) ||
                        (r.MatchScope is { } scope && !Enum.IsDefined(scope))))
                    throw new JsonException();

                if (command == "previewRuleImpact")
                {
                    var impact = RuleImpact.Preview(_settings, proposed);
                    SendReply(requestId, new { ok = true, _settings.Revision, impact });
                    return;
                }
                result = _ruleEdits.Replace(_settings, _settingsStore, expected, id.GetString(), proposed);
            }
        }
        catch (RuleFieldFormatException error)
        {
            SendReply(requestId, new { ok = false, invalidField = error.Field, invalidValue = error.InvalidValue });
            return;
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or ArgumentException)
        {
            SendReply(requestId, new { ok = false, invalidDraft = true });
            return;
        }

        FinishRuleEdit(requestId, result);
    }

    private void FinishRuleEdit(string requestId, RuleEditResult result, string? ruleName = null)
    {
        if (result.Ok && !result.Unchanged)
            ApplyRuleCommit(result.Settings, result.Warning);
        SendReply(requestId, new
        {
            result.Ok, result.Error, result.Changed, result.Warning, ruleName,
            state = _demoMode ? BuildDemoFullState() : BuildFullState()
        });
    }

    private void ApplyRuleCommit(AppSettings committed, string? warning)
    {
        if (_demoMode)
        {
            _settings = committed;
            return;
        }
        _storageWarning = warning;
        if (!string.IsNullOrEmpty(warning))
            _engine.AddLog($"[Storage Warning] {warning}");
        _settings = committed;
        HydrateActiveProfileRuleIcons();
        _engine.UpdateSettings(_settings);
        UpdateTrayState();
    }
}
