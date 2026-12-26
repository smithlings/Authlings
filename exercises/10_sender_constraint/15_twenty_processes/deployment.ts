// I AM NOT DONE

// Replay protection works only where the store is shared. Twenty copies of
// the resource server, each with its own memory store, accept one proof
// twenty times when a load balancer sends the copies to different processes.
// The store also needs a size and a time to live that match the window.
//
// Attack: the same captured proof, sent once to each process behind the load
// balancer. RFC 9449 section 11.1: tracking jti values "may not always be
// feasible in practice, e.g., when multiple servers behind a single endpoint
// have no shared state". Redis documents `noeviction` as "Keys are not
// evicted but the server will return an error when you try to execute
// commands that cache new data": every replay key has a ttl, so every
// `volatile-*` and `allkeys-*` policy may delete a live one.
//
// TODO: choose the values below.
//  1. twentyProcesses: where the replay store lives.
//  2. redisMaxmemoryPolicy: the policy for a Redis that holds only replay keys.
//  3. ttlSeconds: how long a key must live. The freshness window is 60 s old
//     and 5 s ahead, so a proof can be accepted for 65 s; add one second.
//  4. liveKeysAt500rps: keys alive at 500 proofs per second with that ttl.
export const deployment: {
	twentyProcesses: "memory" | "shared";
	redisMaxmemoryPolicy:
		| "noeviction"
		| "allkeys-lru"
		| "allkeys-lfu"
		| "allkeys-random"
		| "volatile-lru"
		| "volatile-lfu"
		| "volatile-random"
		| "volatile-ttl";
	ttlSeconds: number;
	liveKeysAt500rps: number;
} = {
	twentyProcesses: "memory",
	redisMaxmemoryPolicy: "allkeys-lru",
	ttlSeconds: 30,
	liveKeysAt500rps: 0,
};
