// (c) 2016-2022 Jeffrey Crowell, Riccardo Schirone(ret2libc), pancake
// BSD 3 Clause License
// radare2

// Skiplists are a probabilistic datastructure than can be used as a k-v store
// with average case O(lg n) lookup time, and worst case O(n).

// https://en.wikipedia.org/wiki/Skip_list

#include <r_skiplist.h>
#include <r_util/r_assert.h>

#define SKIPLIST_MAX_DEPTH 31

// Only keyed lists keep the insertion path for ordered runs.
typedef struct {
	RSkipList list;
	RSkipListNode *path[SKIPLIST_MAX_DEPTH + 1];
} RKeyedSkipList;

// The forward pointers follow the node in the same allocation. The caller
// fills all level + 1 of them before the node becomes reachable.
static RSkipListNode *r_skiplist_node_new(void *data, int level, ut64 key) {
	RSkipListNode *res = malloc (sizeof (RSkipListNode) + (level + 1) * sizeof (RSkipListNode *));
	if (R_LIKELY (res)) {
		res->data = data;
		res->key = key;
	}
	return res;
}

// Sort key of an element, or 0 when the list does not cache keys.
static inline ut64 node_key(const RSkipList *list, void *data) {
	return list->keyfn? list->keyfn (data): 0;
}

// Compare a node against the element being looked up. With a keyfn this reads
// the cached key and leaves the payload untouched.
static inline int node_cmp(const RSkipList *list, const RSkipListNode *n, void *data, ut64 key) {
	if (list->keyfn) {
		return (n->key < key)? -1: (n->key > key)? 1: 0;
	}
	return list->compare (n->data, data);
}

static void r_skiplist_node_free(RSkipList *list, RSkipListNode *node) {
	if (node) {
		if (list->freefn && node->data) {
			list->freefn (node->data);
		}
		free (node);
	}
}

static inline void init_head(RSkipListNode *head) {
	int i;
	for (i = 0; i <= SKIPLIST_MAX_DEPTH; i++) {
		head->forward[i] = head;
	}
}

// Find the insertion/deletion point for the element `data` in the list.
// The array `updates`, if provided, is filled with the nodes that need to be
// updated for each layer.
//
// NOTE: `updates` should be big enough to contain `list->list_level + 1`
//       elements, when provided.
static RSkipListNode *find_insertpoint(const RSkipList *list, void *data, RSkipListNode **updates, bool by_data) {
	RSkipListNode *x = list->head;
	int i = list->list_level;
	if (by_data) {
		const ut64 key = node_key (list, data);
		for (; i >= 0; i--) {
			RSkipListNode *fi = x->forward[i];
			while (fi != list->head && node_cmp (list, fi, data, key) < 0) {
				x = fi;
				fi = x->forward[i];
			}
			if (updates) {
				updates[i] = x;
			}
		}
	} else {
		for (; i >= 0; i--) {
			RSkipListNode *fi = x->forward[i];
			while (fi != list->head && fi != data) {
				x = fi;
				fi = x->forward[i];
			}
			if (updates) {
				updates[i] = x;
			}
		}
	}
	x = x->forward[0];
	return x;
}

static bool delete_element(RSkipList* list, void* data, bool by_data) {
	int i;
	RSkipListNode *update[SKIPLIST_MAX_DEPTH + 1];

	// locate delete points in the lists of all levels
	RSkipListNode *x = find_insertpoint (list, data, update, by_data);
	// do nothing if the element is not present in the list
	if (x == list->head || node_cmp (list, x, data, node_key (list, data)) != 0) {
		return false;
	}

	// update forward links for all `update` points,
	// by removing the element from the list in each level
	for (i = 0; i <= list->list_level; i++) {
		if (update[i]->forward[i] != x) {
			break;
		}
		update[i]->forward[i] = x->forward[i];
	}
	if (list->keyfn) {
		((RKeyedSkipList *)list)->path[0] = NULL;
	}
	r_skiplist_node_free (list, x);

	// update the level of the list
	while ((list->list_level > 0) &&
		(list->head->forward[list->list_level] == list->head)) {
		list->list_level--;
	}
	list->size--;
	return true;
}

// Takes in a pointer to the function to free a list element, and a pointer to
// a function that returns 0 on equality between two elements, and -1 or 1
// when unequal (for sorting).
// Returns a new heap-allocated skiplist.
R_API RSkipList* r_skiplist_new(RListFree freefn, RListComparator comparefn) {
	return r_skiplist_new_with_key (freefn, comparefn, NULL);
}

// Same, but caching a sort key in every node so that traversal never
// dereferences the payload. See RSkipListKey for the contract keyfn must meet.
R_API RSkipList* r_skiplist_new_with_key(RListFree freefn, RListComparator comparefn, RSkipListKey keyfn) {
	RSkipList *list = keyfn? (RSkipList *)R_NEW0 (RKeyedSkipList): R_NEW0 (RSkipList);
	list->head = r_skiplist_node_new (NULL, SKIPLIST_MAX_DEPTH, 0);
	if (R_UNLIKELY (!list->head)) {
		free (list);
		return NULL;
	}
	init_head (list->head);
	list->list_level = 0;
	list->size = 0;
	list->freefn = freefn;
	list->compare = comparefn;
	list->keyfn = keyfn;
	return list;
}

// Remove all elements from the list
R_API void r_skiplist_purge(RSkipList *list) {
	R_RETURN_IF_FAIL (list);
	RSkipListNode *n = list->head->forward[0];
	while (n != list->head) {
		RSkipListNode *x = n;
		n = n->forward[0];
		r_skiplist_node_free (list, x);
	}
	init_head (list->head);
	if (list->keyfn) {
		((RKeyedSkipList *)list)->path[0] = NULL;
	}
	list->size = 0;
	list->list_level = 0;
}

// Free the entire list and it's element (if freefn is specified)
R_API void r_skiplist_free(RSkipList *list) {
	if (list) {
		r_skiplist_purge (list);
		r_skiplist_node_free (list, list->head);
		free (list);
	}
}

// Inserts an element to the skiplist, and returns a pointer to the element's node.
R_API RSkipListNode* r_skiplist_insert(RSkipList* list, void* data) {
	R_RETURN_VAL_IF_FAIL (list, NULL);
	RSkipListNode *local[SKIPLIST_MAX_DEPTH + 1];
	RSkipListNode **update = list->keyfn? ((RKeyedSkipList *)list)->path: local;
	const ut64 new_key = node_key (list, data);
	RSkipListNode *prev = list->keyfn? update[0]: NULL;
	if (prev && prev != list->head && prev->key == new_key) {
		return prev;
	}
	// The path still names every predecessor if the next key fits this gap.
	RSkipListNode *x;
	if (prev && prev->key < new_key && (prev->forward[0] == list->head || prev->forward[0]->key >= new_key)) {
		x = prev->forward[0];
	} else {
		x = find_insertpoint (list, data, update, true);
	}
	if (x != list->head && !node_cmp (list, x, data, new_key)) {
		return x;
	}

	int i, x_level;
	// randomly choose the number of levels the new node will be put in
	const ut32 ptr = (ut32)((size_t)data);
	ut32 rand_res = (ptr % 251) ^ (ptr % 65521) ^ (ptr % 4294967291) ^ ptr;
	for (x_level = 0; (rand_res & 1) && (x_level < SKIPLIST_MAX_DEPTH); x_level++) {
		rand_res >>= 1;
	}

	x = r_skiplist_node_new (data, x_level, new_key);
	if (!x) {
		return NULL;
	}
	for (i = 0; i <= x_level; i++) {
		RSkipListNode *before = i > list->list_level? list->head: update[i];
		x->forward[i] = before->forward[i];
		before->forward[i] = x;
		update[i] = x;
	}
	list->list_level = R_MAX (list->list_level, x_level);
	list->size++;
	return x;
}

R_API bool r_skiplist_insert_autofree(RSkipList* list, void* data) {
	R_RETURN_VAL_IF_FAIL (list, false);
	RSkipListNode* node = r_skiplist_insert (list, data);
	if (node && data != node->data) { // duplicate
		if (list->freefn) {
			list->freefn (data);
		}
		return false;
	}
	return true;
}

// Delete node with data as it's payload.
R_API bool r_skiplist_delete(RSkipList* list, void* data) {
	R_RETURN_VAL_IF_FAIL (list, false);
	return delete_element (list, data, true);
}

// Delete the given RSkipListNode from the skiplist
R_API bool r_skiplist_delete_node(RSkipList *list, RSkipListNode *node) {
	R_RETURN_VAL_IF_FAIL (list, false);
	return delete_element (list, node, false);
}

R_API RSkipListNode* r_skiplist_find(const RSkipList* list, void* data) {
	R_RETURN_VAL_IF_FAIL (list, NULL);
	RSkipListNode* x = find_insertpoint (list, data, NULL, true);
	if (x != list->head && node_cmp (list, x, data, node_key (list, data)) == 0) {
		return x;
	}
	return NULL;
}

R_API RSkipListNode* r_skiplist_find_geq(RSkipList* list, void* data) {
	R_RETURN_VAL_IF_FAIL (list, NULL);
	RSkipListNode* x = find_insertpoint (list, data, NULL, true);
	return x != list->head ? x : NULL;
}

R_API RSkipListNode* r_skiplist_find_leq(RSkipList* list, void* data) {
	R_RETURN_VAL_IF_FAIL (list, NULL);
	RSkipListNode *x = list->head;
	const ut64 key = node_key (list, data);
	int i;

	for (i = list->list_level; i >= 0; i--) {
#if 0
		while (x->forward[i] != list->head && x->forward[i] != data) {
			x = x->forward[i];
		}
#else
		RSkipListNode *fi = x->forward[i];
		while (fi != list->head && node_cmp (list, fi, data, key) <= 0) {
			x = fi;
			fi = x->forward[i];
		}
#endif
	}
	return x != list->head ? x : NULL;
}

// Move all the elements of `l2` in `l1`.
R_API void r_skiplist_join(RSkipList *l1, RSkipList *l2) {
	R_RETURN_IF_FAIL (l1 && l2);
	RSkipListNode *it;
	void *data;

	r_skiplist_foreach (l2, it, data) {
		r_skiplist_insert (l1, data);
	}

	r_skiplist_purge (l2);
}

// Returns the first data element in the list, if present, NULL otherwise
R_API void *r_skiplist_get_first(RSkipList *list) {
	R_RETURN_VAL_IF_FAIL (list, NULL);
	RSkipListNode *res = list->head->forward[0];
	return res == list->head ? NULL : res->data;
}

// Returns the nth data element in the list, if present, NULL otherwise
R_API void *r_skiplist_get_n(RSkipList *list, int n) {
	R_RETURN_VAL_IF_FAIL (list && n >= 0, NULL);
	int count = 0;
	RSkipListNode *node;
	void *data;
	r_skiplist_foreach (list, node, data) {
		if (count == n) {
			return data;
		}
		count++;
	}
	return NULL;
}


R_API void* r_skiplist_get_geq(RSkipList* list, void* data) {
	RSkipListNode *x = r_skiplist_find_geq (list, data);
	return x ? x->data : NULL;
}

R_API void* r_skiplist_get_leq(RSkipList* list, void* data) {
	RSkipListNode *x = r_skiplist_find_leq (list, data);
	return x ? x->data : NULL;
}

R_API void* r_skiplist_get_geq_key(RSkipList* list, ut64 key) {
	R_RETURN_VAL_IF_FAIL (list && list->keyfn, NULL);
	RSkipListNode *x = list->head;
	int i;
	for (i = list->list_level; i >= 0; i--) {
		RSkipListNode *fi = x->forward[i];
		while (fi != list->head && fi->key < key) {
			x = fi;
			fi = x->forward[i];
		}
	}
	x = x->forward[0];
	return x != list->head? x->data: NULL;
}

R_API void* r_skiplist_get_leq_key(RSkipList* list, ut64 key) {
	R_RETURN_VAL_IF_FAIL (list && list->keyfn, NULL);
	RSkipListNode *x = list->head;
	int i;
	for (i = list->list_level; i >= 0; i--) {
		RSkipListNode *fi = x->forward[i];
		while (fi != list->head && fi->key <= key) {
			x = fi;
			fi = x->forward[i];
		}
	}
	return x != list->head? x->data: NULL;
}

// Return true if the list is empty
R_API bool r_skiplist_empty(RSkipList *list) {
	R_RETURN_VAL_IF_FAIL (list, false);
	return list->size == 0;
}

// Return a new allocated RList representing the given `list`
//
// NOTE: the data will be shared between the two lists. The user of this
//       function should choose which list will "own" the data pointers.
R_API RList *r_skiplist_to_list(RSkipList *list) {
	R_RETURN_VAL_IF_FAIL (list, NULL);
	RList *res = r_list_new ();
	if (R_UNLIKELY (!res)) {
		return NULL;
	}
	RSkipListNode *n;
	void *data;
	r_skiplist_foreach (list, n, data) {
		r_list_append (res, data);
	}
	return res;
}
