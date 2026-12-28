namespace PidRoute.Core.Routing;

/// <summary>
/// Observed process identities, independent of Win32. Exited ancestors survive while referenced,
/// plus a grace period. Capacity pressure may evict even referenced history, never live identities.
/// All accesses are serialized; callers must still validate live PID identities at routing time.
/// An exit discovered by polling is only an upper lifetime bound; unobserved instances are not recoverable.
/// </summary>
public sealed class ProcessAncestryStore
{
    public const int DefaultCapacity = 4096;
    private readonly object _sync = new();
    private readonly Dictionary<uint, ProcessMetadata> _live = new();
    private readonly Dictionary<(uint Pid, long Creation), Tombstone> _exited = new();
    private readonly Dictionary<uint, List<Tombstone>> _byPid = new();
    private readonly long _graceMs;
    private readonly int _capacity;

    private sealed class Tombstone
    {
        public required ProcessMetadata Meta { get; init; }
        public long ExitFileTime { get; init; }
        public long RetainedAtTickMs { get; set; }
    }

    public ProcessAncestryStore(long graceMs = 60_000, int capacity = DefaultCapacity)
    {
        if (graceMs < 0 || capacity < 1) throw new ArgumentOutOfRangeException();
        _graceMs = graceMs;
        _capacity = capacity;
    }

    public int TombstoneCount { get { lock (_sync) return _exited.Count; } }

    public ProcessMetadata? GetLive(uint pid)
    {
        lock (_sync) return _live.GetValueOrDefault(pid);
    }

    public void Observe(ProcessMetadata meta, long nowTickMs)
    {
        if (meta.CreationFileTime <= 0) return;
        lock (_sync)
        {
            if (_live.TryGetValue(meta.Pid, out var old) && old.CreationFileTime != meta.CreationFileTime)
                RetireCore(meta.Pid, nowTickMs, meta.CreationFileTime);
            _live[meta.Pid] = meta;
            Remove((meta.Pid, meta.CreationFileTime));
            TrimCapacity();
        }
    }

    public void Retire(uint pid, long nowTickMs, long exitFileTime)
    {
        lock (_sync)
        {
            RetireCore(pid, nowTickMs, exitFileTime);
            TrimCapacity();
        }
    }

    private void RetireCore(uint pid, long nowTickMs, long exitFileTime)
    {
        if (!_live.Remove(pid, out var meta)) return;
        var entry = new Tombstone { Meta = meta, ExitFileTime = exitFileTime, RetainedAtTickMs = nowTickMs };
        _exited[(pid, meta.CreationFileTime)] = entry;
        if (!_byPid.TryGetValue(pid, out var entries))
            _byPid[pid] = entries = [];
        entries.Add(entry);
    }

    public ProcessMetadata? GetParent(uint pid, long childCreationFileTime)
    {
        lock (_sync) return GetParentCore(pid, childCreationFileTime);
    }

    private ProcessMetadata? GetParentCore(uint pid, long childCreationFileTime)
    {
        // Unknown creation times cannot establish a historical parent identity safely.
        if (childCreationFileTime <= 0) return null;
        ProcessMetadata? best = null;
        long end = long.MaxValue;
        if (_live.TryGetValue(pid, out var live) && live.CreationFileTime <= childCreationFileTime)
            best = live;
        if (_byPid.TryGetValue(pid, out var entries))
        {
            foreach (var entry in entries)
            {
                if (entry.Meta.CreationFileTime <= childCreationFileTime &&
                    (best is null || entry.Meta.CreationFileTime > best.CreationFileTime))
                {
                    best = entry.Meta;
                    end = entry.ExitFileTime;
                }
            }
        }
        // Do not bridge a known lifetime gap to an older, unrelated PID instance.
        return childCreationFileTime <= end ? best : null;
    }

    public void Prune(IReadOnlySet<uint> alivePids, long nowTickMs, long exitFileTime,
        long snapshotStartFileTime = long.MaxValue)
    {
        lock (_sync)
        {
            // Processes created after the snapshot began may be missing from it while still alive.
            foreach (uint pid in _live.Values.Where(m => !alivePids.Contains(m.Pid) &&
                         m.CreationFileTime <= snapshotStartFileTime).Select(m => m.Pid).ToArray())
                RetireCore(pid, nowTickMs, exitFileTime);

            var referenced = new HashSet<(uint, long)>();
            foreach (var child in _live.Values.Concat(_exited.Values.Select(e => e.Meta)))
            {
                var parent = GetParentCore(child.ParentPid, child.CreationFileTime);
                if (parent is not null && parent.Pid != child.Pid)
                    referenced.Add((parent.Pid, parent.CreationFileTime));
            }
            foreach (var (key, entry) in _exited.ToArray())
            {
                if (referenced.Contains(key))
                    entry.RetainedAtTickMs = nowTickMs;
                else if (nowTickMs - entry.RetainedAtTickMs > _graceMs)
                    Remove(key);
            }
            TrimCapacity();
        }
    }

    private void TrimCapacity()
    {
        if (_exited.Count <= _capacity) return;
        foreach (var key in _exited.OrderBy(e => e.Value.RetainedAtTickMs)
                     .Take(_exited.Count - _capacity).Select(e => e.Key).ToArray())
            Remove(key);
    }

    private void Remove((uint Pid, long Creation) key)
    {
        if (!_exited.Remove(key, out var entry)) return;
        var entries = _byPid[key.Pid];
        entries.Remove(entry);
        if (entries.Count == 0) _byPid.Remove(key.Pid);
    }
}
