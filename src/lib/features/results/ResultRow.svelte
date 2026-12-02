<script lang="ts">
	import { File, Folder, FolderSymlink, Lock, SquareArrowOutUpRight } from '@lucide/svelte';
	import Checkbox from '#lib/components/ui/Checkbox.svelte';
	import CategoryChip from '#lib/components/CategoryChip.svelte';
	import { api } from '#lib/api/index.ts';
	import type { ScanCandidate } from '#lib/types/ipc.ts';
	import { formatBytes, formatCount } from '#lib/utils/format.ts';
	import { toasts } from '#lib/stores/toast.svelte.ts';

	let {
		candidate,
		selected,
		onToggle
	}: {
		candidate: ScanCandidate;
		selected: boolean;
		onToggle: () => void;
	} = $props();

	async function reveal() {
		try {
			await api.revealInFinder(candidate.path);
		} catch (e) {
			toasts.error('Could not reveal in Finder', String(e));
		}
	}
</script>

<div
	class="group flex h-full items-center gap-3 rounded-xl border border-transparent px-2.5 transition {candidate.locked
		? 'opacity-55'
		: selected
			? 'bg-brand-soft/60'
			: 'hover:bg-surface-3'}"
	title={candidate.locked
		? 'Managed by macOS — it controls this folder and won’t let it be removed, so it can’t be selected.'
		: undefined}
>
	<Checkbox
		checked={selected && !candidate.locked}
		disabled={candidate.locked}
		onchange={onToggle}
		label={candidate.locked
			? `${candidate.ruleLabel} is managed by macOS and can't be selected`
			: `Select ${candidate.ruleLabel}`}
	/>

	<span
		class="grid h-9 w-9 shrink-0 place-items-center rounded-xl bg-surface-3 text-muted group-hover:text-brand"
	>
		{#if candidate.locked}
			<Lock class="h-4 w-4" />
		{:else if candidate.isSymlink}
			<FolderSymlink class="h-4 w-4" />
		{:else if candidate.isDir}
			<Folder class="h-4 w-4" />
		{:else}
			<File class="h-4 w-4" />
		{/if}
	</span>

	<div class="min-w-0 flex-1">
		<div class="flex items-center gap-2">
			<span class="truncate text-sm font-semibold text-ink">{candidate.ruleLabel}</span>
			<CategoryChip category={candidate.category} class="hidden sm:inline-flex" />
			{#if candidate.locked}
				<span
					class="inline-flex shrink-0 items-center gap-1 rounded-full bg-surface-3 px-2 py-0.5 text-[11px] font-medium text-muted"
				>
					<Lock class="h-3 w-3" /> Managed by macOS
				</span>
			{/if}
		</div>
		<p class="truncate font-mono text-xs text-faint">{candidate.displayPath}</p>
	</div>

	<span class="w-20 shrink-0 text-right text-sm font-semibold tabular-nums text-ink">
		{formatBytes(candidate.sizeBytes)}
	</span>
	<span class="hidden w-16 shrink-0 text-right text-sm tabular-nums text-muted lg:block">
		{formatCount(candidate.itemCount)}
	</span>
	<span class="hidden w-32 shrink-0 truncate text-right text-xs text-muted xl:block">
		{candidate.group.replace(/^\/Users\/[^/]+/, '~')}
	</span>

	<button
		type="button"
		aria-label="Show {candidate.ruleLabel} in Finder"
		title="Show in Finder"
		onclick={reveal}
		class="grid h-8 w-8 shrink-0 place-items-center rounded-lg text-faint opacity-0 transition hover:bg-surface-2 hover:text-ink focus-visible:opacity-100 group-hover:opacity-100"
	>
		<SquareArrowOutUpRight class="h-4 w-4" />
	</button>
</div>
