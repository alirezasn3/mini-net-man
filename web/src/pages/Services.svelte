<script>
  import { api } from '../lib/api.js'
  import { act } from '../lib/state.svelte.js'

  let units = $state([])
  let available = $state(true)
  let reason = $state('')
  let loaded = $state(false)
  let error = $state('')
  let query = $state('')
  let filter = $state('all') // all | running | failed | network
  let live = $state(true)
  let busy = $state(null) // "name action"

  let open = $state(null) // service whose status and logs are shown
  let detail = $state({ status: '', logs: '', error: '', loading: false })
  let lines = $state(100)

  async function load() {
    try {
      const r = await api('GET', '/api/services')
      available = r.available
      reason = r.reason ?? ''
      units = r.units
      error = ''
    } catch (e) {
      error = e.message
    }
    loaded = true
  }
  $effect(() => {
    load()
  })
  $effect(() => {
    if (!live) return
    const t = setInterval(load, 5000)
    return () => clearInterval(t)
  })

  async function show(name) {
    open = name
    await loadDetail()
  }
  async function loadDetail() {
    if (!open) return
    const name = open
    detail.loading = true
    try {
      const enc = encodeURIComponent(name)
      const [s, l] = await Promise.all([api('GET', `/api/services/${enc}/status`), api('GET', `/api/services/${enc}/logs?lines=${lines}`)])
      if (open === name) detail = { status: s.status, logs: l.logs, error: '', loading: false }
    } catch (e) {
      if (open === name) detail = { status: '', logs: '', error: e.message, loading: false }
    }
  }

  const risky = (u, action) => (u.risk_actions ?? []).includes(action)
  async function run(u, action) {
    let confirmed = false
    if (risky(u, action)) {
      if (!confirm(`${action[0].toUpperCase()}${action.slice(1)} ${u.name}?\n\n${u.risk}\n\nUse Safe mode first if you are not sure.`)) return
      confirmed = true
    }
    busy = `${u.name} ${action}`
    const ok = await act(() => api('POST', `/api/services/${encodeURIComponent(u.name)}/${action}`, { confirm: confirmed }), `${action} ${u.name}`)
    busy = null
    // Restarting the panel itself drops the connection for a moment.
    if (ok) setTimeout(() => (load(), open === u.name && loadDetail()), action === 'restart' && u.name === 'mini-net-man.service' ? 2500 : 300)
  }

  const running = (u) => u.active === 'active' || u.active === 'activating'
  const stateText = (u) => (u.active === u.sub ? u.active : `${u.active} (${u.sub})`)
  const stateClass = (u) =>
    u.active === 'failed' ? 'bg-red-500/15 text-red-300' : u.active === 'active' ? 'bg-emerald-500/15 text-emerald-300' : u.active === 'inactive' ? 'bg-slate-800 text-slate-400' : 'bg-amber-500/15 text-amber-300'
  const bootClass = (u) => (u.enabled === 'enabled' ? 'bg-accent-600/20 text-accent-300' : 'bg-slate-800 text-slate-400')

  const shown = $derived(
    units
      .filter((u) => {
        if (filter === 'running' && !running(u)) return false
        if (filter === 'failed' && u.active !== 'failed') return false
        if (filter === 'network' && !u.network) return false
        const q = query.trim().toLowerCase()
        return !q || `${u.name} ${u.description}`.toLowerCase().includes(q)
      })
      // Failed first, then networking, then by name.
      .sort((a, b) => (b.active === 'failed') - (a.active === 'failed') || (b.network ?? false) - (a.network ?? false) || a.name.localeCompare(b.name)),
  )
  const failed = $derived(units.filter((u) => u.active === 'failed').length)
  const count = (f) => units.filter((u) => (f === 'running' ? running(u) : f === 'failed' ? u.active === 'failed' : f === 'network' ? u.network : true)).length
</script>

<div class="space-y-5">
  <p class="text-sm text-slate-500">
    The systemd services on this machine, like <span class="mono">systemctl list-units</span>. Start, stop and restart act now; enable and disable decide whether a service starts at boot. Networking services are listed first. These actions need a logged-in session, not an API token.
  </p>

  {#if loaded && !available}
    <section class="card px-4 py-6 text-sm text-slate-400">{reason}</section>
  {:else}
    <section class="card">
      <header class="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-slate-800 px-4 py-3">
        <h2 class="mr-auto text-sm font-semibold">
          Services <span class="ml-1 font-normal text-slate-500">{shown.length}{shown.length !== units.length ? ` of ${units.length}` : ''}</span>
          {#if failed}<span class="ml-2 font-normal text-red-400">· {failed} failed</span>{/if}
        </h2>
        <label class="flex items-center gap-1.5 text-xs text-slate-400"><input type="checkbox" class="size-3.5 accent-accent-600" bind:checked={live} /> Live</label>
        <button class="btn btn-sm" onclick={load}>Refresh</button>
      </header>

      <div class="flex flex-wrap items-center gap-3 border-b border-slate-800 px-4 py-3">
        <input class="input max-w-56 py-1 text-xs" type="search" placeholder="Search name or description…" aria-label="Search" bind:value={query} />
        <div class="flex flex-wrap gap-1" role="group" aria-label="Show">
          {#each [['all', 'All'], ['running', 'Running'], ['failed', 'Failed'], ['network', 'Networking']] as [f, label]}
            <button class="btn btn-sm {filter === f ? 'btn-primary' : 'btn-ghost'}" aria-pressed={filter === f} onclick={() => (filter = f)}>{label} <span class="opacity-60">{count(f)}</span></button>
          {/each}
        </div>
      </div>

      {#if error}
        <p class="px-4 py-3 text-sm text-red-400">{error}</p>
      {:else if loaded}
        <ul class="divide-y divide-slate-800/60">
          {#each shown as u (u.name)}
            <li class="px-4 py-3 {open === u.name ? 'bg-slate-950/40' : ''}">
              <div class="flex flex-wrap items-center gap-x-4 gap-y-2">
                <div class="min-w-0 flex-1 basis-56">
                  <div class="mono break-all">{u.name}{#if u.network}<span class="badge ml-2 bg-sky-500/15 text-sky-300">network</span>{/if}</div>
                  <div class="truncate text-xs text-slate-500" title={u.description}>{u.description}</div>
                </div>
                <div class="flex items-center gap-2">
                  <span class="badge {stateClass(u)}">{stateText(u)}</span>
                  <span class="badge {bootClass(u)}" title="Starts at boot?">{u.enabled || 'boot: unknown'}</span>
                </div>
                <div class="flex flex-wrap gap-1">
                  {#if running(u)}
                    <button class="btn btn-sm" disabled={busy !== null} onclick={() => run(u, 'restart')}>Restart</button>
                    <button class="btn btn-sm btn-danger" disabled={busy !== null} onclick={() => run(u, 'stop')}>Stop</button>
                  {:else}
                    <button class="btn btn-sm" disabled={busy !== null || u.enabled === 'masked'} onclick={() => run(u, 'start')}>Start</button>
                  {/if}
                  {#if u.enabled === 'enabled'}
                    <button class="btn btn-sm btn-ghost" disabled={busy !== null} onclick={() => run(u, 'disable')}>Disable</button>
                  {:else if u.enabled === 'disabled'}
                    <button class="btn btn-sm btn-ghost" disabled={busy !== null} onclick={() => run(u, 'enable')}>Enable</button>
                  {/if}
                  <button class="btn btn-sm btn-ghost" aria-expanded={open === u.name} onclick={() => (open === u.name ? (open = null) : show(u.name))}>{open === u.name ? 'Hide logs' : 'Logs'}</button>
                </div>
              </div>

              {#if open === u.name}
                <div class="mt-3 space-y-2">
                  <div class="flex flex-wrap items-center gap-3 text-xs text-slate-400">
                    <label class="flex items-center gap-1.5">Last
                      <select class="input w-auto py-0.5 text-xs" bind:value={lines} onchange={loadDetail}>
                        {#each [50, 100, 300, 1000] as n}<option value={n}>{n}</option>{/each}
                      </select> lines
                    </label>
                    <button class="btn btn-sm" onclick={loadDetail}>{detail.loading ? 'Loading…' : 'Reload'}</button>
                  </div>
                  {#if detail.error}
                    <p class="text-sm text-red-400">{detail.error}</p>
                  {:else}
                    {#if detail.status}<pre class="mono max-h-48 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-3 text-xs whitespace-pre-wrap text-slate-300">{detail.status}</pre>{/if}
                    <pre class="mono max-h-96 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-3 text-xs whitespace-pre-wrap text-slate-400">{detail.logs || (detail.loading ? 'Loading…' : 'No log lines.')}</pre>
                  {/if}
                </div>
              {/if}
            </li>
          {:else}
            <li class="px-4 py-6 text-center text-sm text-slate-500">No services match.</li>
          {/each}
        </ul>
      {/if}
    </section>
  {/if}
</div>
