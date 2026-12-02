<script lang="ts">
	let { size = 40, class: klass = '' }: { size?: number; class?: string } = $props();
</script>

<img
	src="/app-icon.png"
	alt="MacClean"
	width={size}
	height={size}
	class="drop-shadow-[0_6px_10px_rgb(124_92_252/0.4)] {klass}"
	style="width:{size}px;height:{size}px"
/>
