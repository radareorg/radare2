/* radare - MIT - Copyright 2026 - pancake */

// Node based Swift 5 demangler, modeled on swift/lib/Demangling/Demangler.cpp
// and NodePrinter.cpp. Returns NULL for anything it does not fully understand.

enum {
	K_NONE,
	K_Global, K_Suffix, K_Type, K_TypeMangling, K_Identifier, K_Module,
	K_Class, K_Structure, K_Enum, K_Protocol, K_TypeAlias, K_OtherNominalType,
	K_BoundGenericClass, K_BoundGenericStructure, K_BoundGenericEnum, K_BoundGenericProtocol,
	K_BoundGenericTypeAlias, K_BoundGenericOtherNominalType, K_BoundGenericFunction, K_BoundGenericOtherType,
	K_TypeList, K_Tuple, K_TupleElement, K_TupleElementName, K_VariadicMarker,
	K_EmptyList, K_FirstElementMarker, K_LabelList,
	K_FunctionType, K_NoEscapeFunctionType, K_AutoClosureType, K_EscapingAutoClosureType,
	K_ThinFunctionType, K_CFunctionPointer, K_ObjCBlock, K_UncurriedFunctionType,
	K_ArgumentTuple, K_ReturnType, K_ThrowsAnnotation, K_TypedThrowsAnnotation, K_AsyncAnnotation,
	K_ConcurrentFunctionType, K_GlobalActorFunctionType, K_IsolatedAnyFunctionType, K_SendingResultFunctionType,
	K_Function, K_Variable, K_Subscript, K_Static, K_Extension, K_PrivateDeclName, K_LocalDeclName,
	K_RelatedEntityDeclName, K_InfixOperator, K_PrefixOperator, K_PostfixOperator,
	K_Getter, K_Setter, K_ModifyAccessor, K_Modify2Accessor, K_ReadAccessor, K_Read2Accessor,
	K_WillSet, K_DidSet, K_GlobalGetter, K_MaterializeForSet, K_InitAccessor,
	K_UnsafeAddressor, K_UnsafeMutableAddressor, K_OwningAddressor, K_OwningMutableAddressor,
	K_Allocator, K_Constructor, K_Destructor, K_Deallocator, K_IsolatedDeallocator,
	K_IVarInitializer, K_IVarDestroyer, K_Initializer, K_ExplicitClosure, K_ImplicitClosure,
	K_DefaultArgumentInitializer, K_PropertyWrapperBackingInitializer, K_PropertyWrapperInitFromProjectedValue,
	K_Index, K_Number,
	K_Metatype, K_ExistentialMetatype, K_MetatypeRepresentation, K_InOut, K_Shared, K_Owned,
	K_Weak, K_Unowned, K_Unmanaged, K_DynamicSelf, K_Isolated, K_Sending, K_CompileTimeLiteral, K_ConstValue,
	K_NoDerivative, K_ProtocolList, K_ProtocolListWithClass, K_ProtocolListWithAnyObject, K_ErrorType,
	K_BuiltinTypeName, K_DependentGenericParamType, K_DependentMemberType, K_DependentAssociatedTypeRef,
	K_DependentGenericType, K_DependentGenericSignature, K_DependentGenericParamCount,
	K_DependentGenericConformanceRequirement, K_DependentGenericSameTypeRequirement,
	K_DependentGenericLayoutRequirement, K_DependentGenericParamPackMarker,
	K_OpaqueReturnType, K_OpaqueReturnTypeOf, K_OpaqueType, K_OpaqueReturnTypeIndex,
	K_ProtocolConformance, K_ProtocolConformanceRefInTypeModule, K_ProtocolConformanceRefInProtocolModule,
	K_ProtocolConformanceRefInOtherModule, K_ConcreteProtocolConformance,
	K_DependentProtocolConformanceRoot, K_DependentProtocolConformanceInherited,
	K_DependentProtocolConformanceAssociated, K_AnyProtocolConformanceList, K_RetroactiveConformance,
	K_TypeSymbolicReference,
	// function attributes
	K_PartialApplyForwarder, K_PartialApplyObjCForwarder, K_ObjCAttribute, K_NonObjCAttribute,
	K_DynamicAttribute, K_DirectMethodReferenceAttribute, K_MergedFunction, K_DistributedThunk,
	K_DistributedAccessor, K_DynamicallyReplaceableFunctionVar, K_DynamicallyReplaceableFunctionKey,
	K_DynamicallyReplaceableFunctionImpl, K_AsyncFunctionPointer, K_AsyncAwaitResumePartialFunction,
	K_AsyncSuspendResumePartialFunction, K_OutlinedVariable, K_BackDeploymentThunk, K_BackDeploymentFallback,
	K_FunctionSignatureSpecialization, K_GenericSpecialization, K_GenericSpecializationNotReAbstracted,
	K_GenericSpecializationInResilienceDomain, K_GenericSpecializationPrespecialized, K_InlinedGenericFunction,
	K_GenericPartialSpecialization, K_GenericPartialSpecializationNotReAbstracted,
	K_GenericSpecializationParam, K_SpecializationPassID, K_IsSerialized,
	K_FunctionSignatureSpecializationParam, K_FunctionSignatureSpecializationReturn,
	K_FunctionSignatureSpecializationParamKind, K_FunctionSignatureSpecializationParamPayload,
	// thunks and descriptors with a child
	K_CurryThunk, K_DispatchThunk, K_MethodDescriptor, K_ProtocolWitness, K_ProtocolSelfConformanceWitness,
	K_VTableThunk, K_ReabstractionThunk, K_ReabstractionThunkHelper, K_ReabstractionThunkHelperWithSelf,
	K_CoroutineContinuationPrototype, K_AssociatedTypeDescriptor, K_ProtocolRequirementsBaseDescriptor,
	K_DefaultAssociatedTypeMetadataAccessor, K_TypeMetadata, K_TypeMetadataAccessFunction,
	K_CanonicalSpecializedGenericTypeMetadataAccessFunction, K_ProtocolConformanceDescriptor,
	K_ReflectionMetadataBuiltinDescriptor, K_ReflectionMetadataSuperclassDescriptor,
	K_TypeMetadataDemanglingCache, K_FullTypeMetadata, K_ReflectionMetadataFieldDescriptor,
	K_OpaqueTypeDescriptorAccessor, K_OpaqueTypeDescriptorAccessorImpl, K_TypeMetadataInstantiationFunction,
	K_TypeMetadataInstantiationCache, K_OpaqueTypeDescriptorAccessorKey, K_OpaqueTypeDescriptorAccessorVar,
	K_MetadataInstantiationCache, K_TypeMetadataSingletonInitializationCache, K_TypeMetadataLazyCache,
	K_Metaclass, K_NominalTypeDescriptor, K_NoncanonicalSpecializedGenericTypeMetadata,
	K_ClassMetadataBaseOffset, K_ProtocolDescriptor, K_GenericTypeMetadataPattern, K_OpaqueTypeDescriptor,
	K_TypeMetadataCompletionFunction, K_ObjCResilientClassStub, K_ProtocolSelfConformanceDescriptor,
	K_FullObjCResilientClassStub, K_MethodLookupFunction, K_ObjCMetadataUpdateFunction, K_PropertyDescriptor,
	K_CanonicalSpecializedGenericMetaclass, K_NoncanonicalSpecializedGenericTypeMetadataCache,
	K_EnumCase, K_ValueWitnessTable, K_FieldOffset, K_Directness, K_ProtocolWitnessTable,
	K_ProtocolWitnessTablePattern, K_GenericProtocolWitnessTable,
	K_GenericProtocolWitnessTableInstantiationFunction, K_ResilientProtocolWitnessTable,
	K_LazyProtocolWitnessTableAccessor, K_LazyProtocolWitnessTableCacheVariable,
	K_ProtocolWitnessTableAccessor, K_AssociatedTypeMetadataAccessor, K_AssociatedTypeWitnessTableAccessor,
	K_BaseWitnessTableAccessor, K_ProtocolSelfConformanceWitnessTable,
	K_OutlinedCopy, K_OutlinedConsume, K_OutlinedRetain, K_OutlinedRelease, K_OutlinedInitializeWithTake,
	K_OutlinedInitializeWithCopy, K_OutlinedAssignWithTake, K_OutlinedAssignWithCopy, K_OutlinedDestroy,
	K_OutlinedInitializeWithTakeNoValueWitness, K_OutlinedInitializeWithCopyNoValueWitness,
	K_OutlinedAssignWithTakeNoValueWitness, K_OutlinedAssignWithCopyNoValueWitness,
	K_OutlinedDestroyNoValueWitness, K_OutlinedEnumTagStore, K_OutlinedEnumProjectDataForLoad,
	K_OutlinedEnumGetTag, K_OutlinedBridgedMethod,
	K_ProtocolConformanceDescriptorRecord, K_NominalTypeDescriptorRecord, K_OpaqueTypeDescriptorRecord,
	K_ProtocolDescriptorRecord, K_AccessibleFunctionRecord,
	K_KeyPathGetterThunkHelper, K_KeyPathSetterThunkHelper, K_KeyPathEqualsThunkHelper, K_KeyPathHashThunkHelper,
	K_ImplFunctionType, K_ImplEscaping, K_ImplConvention, K_ImplFunctionAttribute, K_ImplFunctionConvention,
	K_ImplFunctionConventionName, K_ImplParameter, K_ImplResult, K_ImplYield, K_ImplErrorResult,
	K_ImplCoroutineKind, K_ImplSendingResult, K_ImplParameterSending, K_ImplParameterIsolated,
	K_ImplParameterImplicitLeading, K_ImplDifferentiabilityKind, K_ImplInvocationSubstitutions,
	K_ImplPatternSubstitutions,
	K_ValueWitness, K_TypeMetadataMangledNameRef, K_AssociatedTypeDescriptorRecord,
	K_AnonymousDescriptor, K_ModuleDescriptor, K_ExtensionDescriptor, K_AssocTypePath,
	K_GlobalVariableOnceFunction, K_GlobalVariableOnceToken, K_GlobalVariableOnceDeclList,
	K_DroppedArgument, K_OutlinedReadOnlyObject, K_NonIsolatedCallerFunctionType,
	K_ReabstractionThunkHelperWithGlobalActor, K_PackExpansion, K_Pack, K_BaseConformanceDescriptor,
	K_LAST
};

#define SDM_MAX_DEPTH 256
#define SDM_MAX_NODES 65536

typedef struct sdm_node_t {
	int kind;
	char *text;
	ut64 index;
	bool has_index;
	ut16 context_depth;
	struct sdm_node_t **kids;
	int nkids;
	int kcap;
} SdmNode;

typedef struct {
	const char *s;
	size_t pos;
	size_t len;
	SdmNode **stack;
	int nstack;
	int stack_cap;
	SdmNode **subs;
	int nsubs;
	int subs_cap;
	SdmNode **all;
	int nall;
	int all_cap;
	const char *words[26];
	int wordlen[26];
	int nwords;
	// pre-demangled targets of the _____ placeholders in _symbolic names
	SdmNode **symrefs;
	int nsymrefs;
	int symref_next;
	int depth;
	bool invalid;
} Sdm;

static bool sdm_grow(SdmNode ***arr, int *n, int *cap) {
	if (*n < *cap) {
		return true;
	}
	int ncap = *cap? *cap * 2: 16;
	SdmNode **tmp = r_array_resize (*arr, ncap, sizeof (SdmNode *));
	if (!tmp) {
		return false;
	}
	*arr = tmp;
	*cap = ncap;
	return true;
}

static SdmNode *sdm_new(Sdm *d, int kind) {
	if (d->nall >= SDM_MAX_NODES || !sdm_grow (&d->all, &d->nall, &d->all_cap)) {
		return NULL;
	}
	SdmNode *n = R_NEW0 (SdmNode);
	n->kind = kind;
	d->all[d->nall++] = n;
	return n;
}

static SdmNode *sdm_text(Sdm *d, int kind, const char *text, int len) {
	SdmNode *n = sdm_new (d, kind);
	if (n) {
		n->text = len < 0? strdup (text): r_str_ndup (text, len);
	}
	return n;
}

static SdmNode *sdm_idx(Sdm *d, int kind, ut64 index) {
	SdmNode *n = sdm_new (d, kind);
	if (n) {
		n->index = index;
		n->has_index = true;
	}
	return n;
}

static SdmNode *sdm_add(SdmNode *parent, SdmNode *child) {
	if (!parent || !child) {
		return NULL;
	}
	if (!sdm_grow (&parent->kids, &parent->nkids, &parent->kcap)) {
		return NULL;
	}
	parent->kids[parent->nkids++] = child;
	return parent;
}

// like sdm_add but a missing child is not an error
static void sdm_add_opt(SdmNode *parent, SdmNode *child) {
	if (parent && child) {
		sdm_add (parent, child);
	}
}

static SdmNode *sdm_with(Sdm *d, int kind, SdmNode *child) {
	if (!child) {
		return NULL;
	}
	return sdm_add (sdm_new (d, kind), child);
}

static SdmNode *sdm_with2(Sdm *d, int kind, SdmNode *a, SdmNode *b) {
	if (!a || !b) {
		return NULL;
	}
	return sdm_add (sdm_add (sdm_new (d, kind), a), b);
}

static SdmNode *sdm_with3(Sdm *d, int kind, SdmNode *a, SdmNode *b, SdmNode *c) {
	if (!a || !b || !c) {
		return NULL;
	}
	return sdm_add (sdm_with2 (d, kind, a, b), c);
}

static SdmNode *sdm_type(Sdm *d, SdmNode *child) {
	return sdm_with (d, K_Type, child);
}

static void sdm_reverse(SdmNode *n, int from) {
	int i = from;
	int j = n->nkids - 1;
	while (i < j) {
		SdmNode *t = n->kids[i];
		n->kids[i] = n->kids[j];
		n->kids[j] = t;
		i++;
		j--;
	}
}

static SdmNode *sdm_kid(SdmNode *n, int i) {
	return (n && i >= 0 && i < n->nkids)? n->kids[i]: NULL;
}

static SdmNode *sdm_kid_of(SdmNode *n, int kind) {
	int i;
	for (i = 0; n && i < n->nkids; i++) {
		if (n->kids[i]->kind == kind) {
			return n->kids[i];
		}
	}
	return NULL;
}

static char sdm_peek(Sdm *d) {
	return d->pos < d->len? d->s[d->pos]: 0;
}

static char sdm_next(Sdm *d) {
	return d->pos < d->len? d->s[d->pos++]: 0;
}

static bool sdm_nextif(Sdm *d, char c) {
	if (sdm_peek (d) == c && c) {
		d->pos++;
		return true;
	}
	return false;
}

static void sdm_push(Sdm *d, SdmNode *n) {
	if (n && sdm_grow (&d->stack, &d->nstack, &d->stack_cap)) {
		d->stack[d->nstack++] = n;
	}
}

static SdmNode *sdm_pop(Sdm *d) {
	return d->nstack > 0? d->stack[--d->nstack]: NULL;
}

static SdmNode *sdm_pop_kind(Sdm *d, int kind) {
	if (d->nstack > 0 && d->stack[d->nstack - 1]->kind == kind) {
		return d->stack[--d->nstack];
	}
	return NULL;
}

typedef bool (*SdmPred)(int kind);

static SdmNode *sdm_pop_if(Sdm *d, SdmPred pred) {
	if (d->nstack > 0 && pred (d->stack[d->nstack - 1]->kind)) {
		return d->stack[--d->nstack];
	}
	return NULL;
}

static void sdm_addsub(Sdm *d, SdmNode *n) {
	if (n && sdm_grow (&d->subs, &d->nsubs, &d->subs_cap)) {
		d->subs[d->nsubs++] = n;
	}
}

static int sdm_natural(Sdm *d) {
	if (!isdigit ((ut8)sdm_peek (d))) {
		return -1000;
	}
	int n = 0;
	while (isdigit ((ut8)sdm_peek (d))) {
		n = n * 10 + (sdm_next (d) - '0');
		if (n > 0xfffffff) {
			return -1000;
		}
	}
	return n;
}

static int sdm_index(Sdm *d) {
	if (sdm_nextif (d, '_')) {
		return 0;
	}
	if (isdigit ((ut8)sdm_peek (d))) {
		int n = sdm_natural (d);
		if (n >= 0 && sdm_nextif (d, '_')) {
			return n + 1;
		}
	}
	return -1000;
}

static SdmNode *sdm_index_node(Sdm *d) {
	int idx = sdm_index (d);
	return idx >= 0? sdm_idx (d, K_Number, idx): NULL;
}

static bool is_decl_name(int k) {
	switch (k) {
	case K_Identifier:
	case K_LocalDeclName:
	case K_PrivateDeclName:
	case K_RelatedEntityDeclName:
	case K_PrefixOperator:
	case K_PostfixOperator:
	case K_InfixOperator:
	case K_TypeSymbolicReference:
		return true;
	}
	return false;
}

static bool is_any_generic(int k) {
	switch (k) {
	case K_Structure:
	case K_Class:
	case K_Enum:
	case K_Protocol:
	case K_OtherNominalType:
	case K_TypeAlias:
	case K_TypeSymbolicReference:
		return true;
	}
	return false;
}

static bool is_entity(int k) {
	if (k == K_Type) {
		return true;
	}
	switch (k) {
	case K_Allocator:
	case K_Constructor:
	case K_Deallocator:
	case K_IsolatedDeallocator:
	case K_DefaultArgumentInitializer:
	case K_Destructor:
	case K_ExplicitClosure:
	case K_Extension:
	case K_Function:
	case K_Getter:
	case K_GlobalGetter:
	case K_IVarInitializer:
	case K_IVarDestroyer:
	case K_ImplicitClosure:
	case K_Initializer:
	case K_MaterializeForSet:
	case K_ModifyAccessor:
	case K_Modify2Accessor:
	case K_Module:
	case K_OwningAddressor:
	case K_OwningMutableAddressor:
	case K_PropertyWrapperBackingInitializer:
	case K_PropertyWrapperInitFromProjectedValue:
	case K_ReadAccessor:
	case K_Read2Accessor:
	case K_Setter:
	case K_Static:
	case K_Subscript:
	case K_UnsafeAddressor:
	case K_UnsafeMutableAddressor:
	case K_Variable:
	case K_WillSet:
	case K_DidSet:
	case K_InitAccessor:
	case K_OpaqueReturnTypeOf:
		return true;
	}
	return is_any_generic (k);
}

static bool is_context(int k) {
	return is_entity (k) && k != K_Type;
}

static bool is_func_attr(int k) {
	switch (k) {
	case K_FunctionSignatureSpecialization:
	case K_GenericSpecialization:
	case K_GenericSpecializationNotReAbstracted:
	case K_GenericSpecializationInResilienceDomain:
	case K_GenericSpecializationPrespecialized:
	case K_InlinedGenericFunction:
	case K_GenericPartialSpecialization:
	case K_GenericPartialSpecializationNotReAbstracted:
	case K_ObjCAttribute:
	case K_NonObjCAttribute:
	case K_DynamicAttribute:
	case K_DirectMethodReferenceAttribute:
	case K_PartialApplyForwarder:
	case K_PartialApplyObjCForwarder:
	case K_OutlinedVariable:
	case K_OutlinedReadOnlyObject:
	case K_OutlinedBridgedMethod:
	case K_MergedFunction:
	case K_DistributedThunk:
	case K_DistributedAccessor:
	case K_DynamicallyReplaceableFunctionImpl:
	case K_DynamicallyReplaceableFunctionKey:
	case K_DynamicallyReplaceableFunctionVar:
	case K_AsyncFunctionPointer:
	case K_AsyncAwaitResumePartialFunction:
	case K_AsyncSuspendResumePartialFunction:
	case K_AccessibleFunctionRecord:
	case K_BackDeploymentThunk:
	case K_BackDeploymentFallback:
		return true;
	}
	return false;
}

static bool is_requirement(int k) {
	switch (k) {
	case K_DependentGenericConformanceRequirement:
	case K_DependentGenericSameTypeRequirement:
	case K_DependentGenericLayoutRequirement:
	case K_DependentGenericParamPackMarker:
		return true;
	}
	return false;
}

static bool is_ident_or_marker(int k) {
	return k == K_Identifier || k == K_FirstElementMarker;
}

static bool is_throws(int k) {
	return k == K_ThrowsAnnotation || k == K_TypedThrowsAnnotation;
}

static bool is_word_start(char c) {
	return c && !isdigit ((ut8)c) && c != '_';
}

static bool is_word_end(char c, char prev) {
	return c == '_' || !c || (!isupper ((ut8)prev) && isupper ((ut8)c));
}

static SdmNode *sdm_operator(Sdm *d);

static SdmNode *sdm_identifier(Sdm *d) {
	bool wordsubst = false;
	bool punycoded = false;
	if (!isdigit ((ut8)sdm_peek (d))) {
		return NULL;
	}
	if (sdm_nextif (d, '0')) {
		if (sdm_nextif (d, '0')) {
			punycoded = true;
		} else {
			wordsubst = true;
		}
	}
	if (punycoded) {
		return NULL;
	}
	RStrBuf *sb = r_strbuf_new ("");
	do {
		while (wordsubst && isalpha ((ut8)sdm_peek (d))) {
			char c = sdm_next (d);
			int wi = 0;
			if (islower ((ut8)c)) {
				wi = c - 'a';
			} else {
				wi = c - 'A';
				wordsubst = false;
			}
			if (wi >= d->nwords) {
				r_strbuf_free (sb);
				return NULL;
			}
			r_strbuf_append_n (sb, d->words[wi], d->wordlen[wi]);
		}
		if (sdm_nextif (d, '0')) {
			break;
		}
		int n = sdm_natural (d);
		if (n <= 0 || d->pos + n > d->len) {
			r_strbuf_free (sb);
			return NULL;
		}
		const char *slice = d->s + d->pos;
		r_strbuf_append_n (sb, slice, n);
		int start = -1;
		int i;
		for (i = 0; i <= n; i++) {
			char c = i < n? slice[i]: 0;
			if (start >= 0 && is_word_end (c, slice[i - 1])) {
				if (i - start >= 2 && d->nwords < 26) {
					d->words[d->nwords] = slice + start;
					d->wordlen[d->nwords] = i - start;
					d->nwords++;
				}
				start = -1;
			}
			if (start < 0 && is_word_start (c)) {
				start = i;
			}
		}
		d->pos += n;
	} while (wordsubst);
	if (!r_strbuf_length (sb)) {
		r_strbuf_free (sb);
		return NULL;
	}
	SdmNode *id = sdm_new (d, K_Identifier);
	if (id) {
		id->text = r_strbuf_drain (sb);
		sdm_addsub (d, id);
	} else {
		r_strbuf_free (sb);
	}
	return id;
}

static SdmNode *sdm_change_kind(Sdm *d, SdmNode *n, int kind) {
	if (!n) {
		return NULL;
	}
	SdmNode *r = sdm_new (d, kind);
	if (!r) {
		return NULL;
	}
	r->text = n->text? strdup (n->text): NULL;
	r->index = n->index;
	r->has_index = n->has_index;
	int i;
	for (i = 0; i < n->nkids; i++) {
		sdm_add (r, n->kids[i]);
	}
	return r;
}

static SdmNode *sdm_pop_module(Sdm *d) {
	SdmNode *id = sdm_pop_kind (d, K_Identifier);
	if (id) {
		return sdm_change_kind (d, id, K_Module);
	}
	return sdm_pop_kind (d, K_Module);
}

static SdmNode *sdm_pop_context(Sdm *d) {
	SdmNode *mod = sdm_pop_module (d);
	if (mod) {
		return mod;
	}
	SdmNode *ty = sdm_pop_kind (d, K_Type);
	if (ty) {
		if (ty->nkids != 1 || !is_context (ty->kids[0]->kind)) {
			return NULL;
		}
		return ty->kids[0];
	}
	return sdm_pop_if (d, is_context);
}

static SdmNode *sdm_pop_type_and_get_child(Sdm *d) {
	SdmNode *ty = sdm_pop_kind (d, K_Type);
	return ty? sdm_kid (ty, 0): NULL;
}

static SdmNode *sdm_pop_type_and_get_any_generic(Sdm *d) {
	SdmNode *child = sdm_pop_type_and_get_child (d);
	return (child && is_any_generic (child->kind))? child: NULL;
}

static SdmNode *sdm_swift_type(Sdm *d, int kind, const char *name) {
	SdmNode *mod = sdm_text (d, K_Module, "Swift", -1);
	SdmNode *id = sdm_text (d, K_Identifier, name, -1);
	return sdm_type (d, sdm_with2 (d, kind, mod, id));
}

static SdmNode *sdm_any_generic_type(Sdm *d, int kind) {
	SdmNode *name = sdm_pop_if (d, is_decl_name);
	SdmNode *ctx = sdm_pop_context (d);
	SdmNode *decl = sdm_with2 (d, kind, ctx, name);
	// Stop building a context chain the printer cannot traverse.
	if (!decl || ctx->context_depth >= SDM_MAX_DEPTH) {
		return NULL;
	}
	decl->context_depth = ctx->context_depth + 1;
	SdmNode *ty = sdm_type (d, decl);
	sdm_addsub (d, ty);
	return ty;
}

typedef struct {
	char c;
	int kind;
	const char *name;
} SdmStdType;

static const SdmStdType sdm_stdtypes[] = {
	{ 'A', K_Structure, "AutoreleasingUnsafeMutablePointer" },
	{ 'a', K_Structure, "Array" },
	{ 'b', K_Structure, "Bool" },
	{ 'D', K_Structure, "Dictionary" },
	{ 'd', K_Structure, "Double" },
	{ 'f', K_Structure, "Float" },
	{ 'h', K_Structure, "Set" },
	{ 'I', K_Structure, "DefaultIndices" },
	{ 'i', K_Structure, "Int" },
	{ 'J', K_Structure, "Character" },
	{ 'N', K_Structure, "ClosedRange" },
	{ 'n', K_Structure, "Range" },
	{ 'O', K_Structure, "ObjectIdentifier" },
	{ 'P', K_Structure, "UnsafePointer" },
	{ 'p', K_Structure, "UnsafeMutablePointer" },
	{ 'R', K_Structure, "UnsafeBufferPointer" },
	{ 'r', K_Structure, "UnsafeMutableBufferPointer" },
	{ 'S', K_Structure, "String" },
	{ 's', K_Structure, "Substring" },
	{ 'u', K_Structure, "UInt" },
	{ 'V', K_Structure, "UnsafeRawPointer" },
	{ 'v', K_Structure, "UnsafeMutableRawPointer" },
	{ 'W', K_Structure, "UnsafeRawBufferPointer" },
	{ 'w', K_Structure, "UnsafeMutableRawBufferPointer" },
	{ 'q', K_Enum, "Optional" },
	{ 'B', K_Protocol, "BinaryFloatingPoint" },
	{ 'E', K_Protocol, "Encodable" },
	{ 'e', K_Protocol, "Decodable" },
	{ 'F', K_Protocol, "FloatingPoint" },
	{ 'G', K_Protocol, "RandomNumberGenerator" },
	{ 'H', K_Protocol, "Hashable" },
	{ 'j', K_Protocol, "Numeric" },
	{ 'K', K_Protocol, "BidirectionalCollection" },
	{ 'k', K_Protocol, "RandomAccessCollection" },
	{ 'L', K_Protocol, "Comparable" },
	{ 'l', K_Protocol, "Collection" },
	{ 'M', K_Protocol, "MutableCollection" },
	{ 'm', K_Protocol, "RangeReplaceableCollection" },
	{ 'Q', K_Protocol, "Equatable" },
	{ 'T', K_Protocol, "Sequence" },
	{ 't', K_Protocol, "IteratorProtocol" },
	{ 'U', K_Protocol, "UnsignedInteger" },
	{ 'X', K_Protocol, "RangeExpression" },
	{ 'x', K_Protocol, "Strideable" },
	{ 'Y', K_Protocol, "RawRepresentable" },
	{ 'y', K_Protocol, "StringProtocol" },
	{ 'Z', K_Protocol, "SignedInteger" },
	{ 'z', K_Protocol, "BinaryInteger" },
	{ 0 }
};

static const SdmStdType sdm_stdtypes_concurrency[] = {
	{ 'A', K_Protocol, "Actor" },
	{ 'C', K_Structure, "CheckedContinuation" },
	{ 'c', K_Structure, "UnsafeContinuation" },
	{ 'E', K_Structure, "CancellationError" },
	{ 'e', K_Structure, "UnownedSerialExecutor" },
	{ 'F', K_Protocol, "Executor" },
	{ 'f', K_Protocol, "SerialExecutor" },
	{ 'G', K_Structure, "TaskGroup" },
	{ 'g', K_Structure, "ThrowingTaskGroup" },
	{ 'h', K_Protocol, "TaskExecutor" },
	{ 'I', K_Protocol, "AsyncIteratorProtocol" },
	{ 'i', K_Protocol, "AsyncSequence" },
	{ 'J', K_Structure, "UnownedJob" },
	{ 'M', K_Class, "MainActor" },
	{ 'P', K_Structure, "TaskPriority" },
	{ 'S', K_Structure, "AsyncStream" },
	{ 's', K_Structure, "AsyncThrowingStream" },
	{ 'T', K_Structure, "Task" },
	{ 't', K_Structure, "UnsafeCurrentTask" },
	{ 0 }
};

static SdmNode *sdm_standard_substitution(Sdm *d) {
	char c = sdm_next (d);
	switch (c) {
	case 'o':
		return sdm_text (d, K_Module, "__C", -1);
	case 'C':
		return sdm_text (d, K_Module, "__C_Synthesized", -1);
	case 'g': {
		SdmNode *ty = sdm_pop_kind (d, K_Type);
		SdmNode *list = sdm_with (d, K_TypeList, ty);
		SdmNode *opt = sdm_type (d, sdm_with2 (d, K_BoundGenericEnum, sdm_swift_type (d, K_Enum, "Optional"), list));
		sdm_addsub (d, opt);
		return opt;
	}
	default:
		break;
	}
	d->pos--;
	int repeat = isdigit ((ut8)sdm_peek (d))? sdm_natural (d): 0;
	if (repeat < 0 || repeat > 2048) {
		return NULL;
	}
	bool second = sdm_nextif (d, 'c');
	c = sdm_next (d);
	const SdmStdType *t = second? sdm_stdtypes_concurrency: sdm_stdtypes;
	for (; t->c; t++) {
		if (t->c == c) {
			SdmNode *n = sdm_swift_type (d, t->kind, t->name);
			while (n && repeat-- > 1) {
				sdm_push (d, n);
			}
			return n;
		}
	}
	return NULL;
}

static SdmNode *sdm_push_multi(Sdm *d, int repeat, int idx) {
	if (idx >= d->nsubs || repeat > 2048) {
		return NULL;
	}
	SdmNode *n = d->subs[idx];
	while (repeat-- > 1) {
		sdm_push (d, n);
	}
	return n;
}

static SdmNode *sdm_multi_substitutions(Sdm *d) {
	int repeat = -1;
	for (;;) {
		char c = sdm_next (d);
		if (!c) {
			return NULL;
		}
		if (islower ((ut8)c)) {
			SdmNode *n = sdm_push_multi (d, repeat, c - 'a');
			if (!n) {
				return NULL;
			}
			sdm_push (d, n);
			repeat = -1;
			continue;
		}
		if (isupper ((ut8)c)) {
			return sdm_push_multi (d, repeat, c - 'A');
		}
		if (c == '_') {
			int idx = repeat + 27;
			return (idx >= 0 && idx < d->nsubs)? d->subs[idx]: NULL;
		}
		d->pos--;
		repeat = sdm_natural (d);
		if (repeat < 0) {
			return NULL;
		}
	}
}

static SdmNode *sdm_pop_function_params(Sdm *d, int kind) {
	SdmNode *params = NULL;
	if (sdm_pop_kind (d, K_EmptyList)) {
		params = sdm_type (d, sdm_new (d, K_Tuple));
	} else {
		params = sdm_pop_kind (d, K_Type);
	}
	return sdm_with (d, kind, params);
}

static SdmNode *sdm_pop_function_type(Sdm *d, int kind) {
	SdmNode *ft = sdm_new (d, kind);
	if (!ft) {
		return NULL;
	}
	sdm_add_opt (ft, sdm_pop_kind (d, K_NonIsolatedCallerFunctionType));
	sdm_add_opt (ft, sdm_pop_kind (d, K_SendingResultFunctionType));
	sdm_add_opt (ft, sdm_pop_kind (d, K_IsolatedAnyFunctionType));
	sdm_add_opt (ft, sdm_pop_kind (d, K_GlobalActorFunctionType));
	sdm_add_opt (ft, sdm_pop_if (d, is_throws));
	sdm_add_opt (ft, sdm_pop_kind (d, K_ConcurrentFunctionType));
	sdm_add_opt (ft, sdm_pop_kind (d, K_AsyncAnnotation));
	ft = sdm_add (ft, sdm_pop_function_params (d, K_ArgumentTuple));
	ft = sdm_add (ft, sdm_pop_function_params (d, K_ReturnType));
	return sdm_type (d, ft);
}

static SdmNode *sdm_pop_function_param_labels(Sdm *d, SdmNode *type) {
	if (sdm_pop_kind (d, K_EmptyList)) {
		return sdm_new (d, K_LabelList);
	}
	if (!type || type->kind != K_Type) {
		return NULL;
	}
	SdmNode *ft = sdm_kid (type, 0);
	if (ft && ft->kind == K_DependentGenericType) {
		ft = sdm_kid (sdm_kid (ft, 1), 0);
	}
	if (!ft || (ft->kind != K_FunctionType && ft->kind != K_NoEscapeFunctionType)) {
		return NULL;
	}
	SdmNode *argtuple = sdm_kid_of (ft, K_ArgumentTuple);
	SdmNode *params = sdm_kid (sdm_kid (argtuple, 0), 0);
	if (!params) {
		return NULL;
	}
	int nparams = params->kind == K_Tuple? params->nkids: 1;
	if (nparams == 0) {
		return NULL;
	}
	SdmNode *list = sdm_new (d, K_LabelList);
	bool haslabels = false;
	int i;
	for (i = 0; i < nparams; i++) {
		SdmNode *label = sdm_pop_if (d, is_ident_or_marker);
		if (!label) {
			return NULL;
		}
		sdm_add (list, label);
		haslabels |= label->kind != K_FirstElementMarker;
	}
	if (!haslabels) {
		return sdm_new (d, K_LabelList);
	}
	sdm_reverse (list, 0);
	return list;
}

static SdmNode *sdm_plain_function(Sdm *d) {
	SdmNode *sig = sdm_pop_kind (d, K_DependentGenericSignature);
	SdmNode *type = sdm_pop_function_type (d, K_FunctionType);
	SdmNode *labels = sdm_pop_function_param_labels (d, type);
	if (sig) {
		type = sdm_type (d, sdm_with2 (d, K_DependentGenericType, sig, type));
	}
	SdmNode *name = sdm_pop_if (d, is_decl_name);
	SdmNode *ctx = sdm_pop_context (d);
	if (labels) {
		return sdm_add (sdm_with3 (d, K_Function, ctx, name, labels), type);
	}
	return sdm_with3 (d, K_Function, ctx, name, type);
}

static SdmNode *sdm_entity(Sdm *d, int kind) {
	SdmNode *type = sdm_pop_kind (d, K_Type);
	SdmNode *labels = sdm_pop_function_param_labels (d, type);
	SdmNode *name = sdm_pop_if (d, is_decl_name);
	SdmNode *ctx = sdm_pop_context (d);
	if (labels) {
		return sdm_add (sdm_with3 (d, kind, ctx, name, labels), type);
	}
	return sdm_with3 (d, kind, ctx, name, type);
}

static SdmNode *sdm_accessor(Sdm *d, SdmNode *child) {
	int kind = 0;
	switch (sdm_next (d)) {
	case 'm': kind = K_MaterializeForSet; break;
	case 's': kind = K_Setter; break;
	case 'g': kind = K_Getter; break;
	case 'G': kind = K_GlobalGetter; break;
	case 'w': kind = K_WillSet; break;
	case 'W': kind = K_DidSet; break;
	case 'r': kind = K_ReadAccessor; break;
	case 'y': kind = K_Read2Accessor; break;
	case 'M': kind = K_ModifyAccessor; break;
	case 'x': kind = K_Modify2Accessor; break;
	case 'i': kind = K_InitAccessor; break;
	case 'a':
		switch (sdm_next (d)) {
		case 'O': kind = K_OwningMutableAddressor; break;
		case 'o': kind = K_OwningMutableAddressor; break;
		case 'u': kind = K_UnsafeMutableAddressor; break;
		default: return NULL;
		}
		break;
	case 'l':
		switch (sdm_next (d)) {
		case 'O': kind = K_OwningAddressor; break;
		case 'o': kind = K_OwningAddressor; break;
		case 'u': kind = K_UnsafeAddressor; break;
		default: return NULL;
		}
		break;
	case 'p':
		return child;
	default:
		return NULL;
	}
	return sdm_with (d, kind, child);
}

static SdmNode *sdm_subscript(Sdm *d) {
	SdmNode *pname = sdm_pop_kind (d, K_PrivateDeclName);
	SdmNode *type = sdm_pop_kind (d, K_Type);
	SdmNode *labels = sdm_pop_function_param_labels (d, type);
	SdmNode *ctx = sdm_pop_context (d);
	SdmNode *sub = sdm_with (d, K_Subscript, ctx);
	sdm_add_opt (sub, labels);
	sub = sdm_add (sub, type);
	sdm_add_opt (sub, pname);
	return sub? sdm_accessor (d, sub): NULL;
}

static SdmNode *sdm_function_entity(Sdm *d) {
	enum { ARGS_NONE, ARGS_TYPE_NAME, ARGS_TYPE_INDEX, ARGS_INDEX } args = ARGS_NONE;
	int kind = 0;
	switch (sdm_next (d)) {
	case 'D': kind = K_Deallocator; break;
	case 'd': kind = K_Destructor; break;
	case 'Z': kind = K_IsolatedDeallocator; break;
	case 'E': kind = K_IVarDestroyer; break;
	case 'e': kind = K_IVarInitializer; break;
	case 'i': kind = K_Initializer; break;
	case 'C': args = ARGS_TYPE_NAME; kind = K_Allocator; break;
	case 'c': args = ARGS_TYPE_NAME; kind = K_Constructor; break;
	case 'U': args = ARGS_TYPE_INDEX; kind = K_ExplicitClosure; break;
	case 'u': args = ARGS_TYPE_INDEX; kind = K_ImplicitClosure; break;
	case 'A': args = ARGS_INDEX; kind = K_DefaultArgumentInitializer; break;
	case 'P': kind = K_PropertyWrapperBackingInitializer; break;
	case 'W': kind = K_PropertyWrapperInitFromProjectedValue; break;
	default: return NULL;
	}
	SdmNode *name_or_index = NULL;
	SdmNode *ptype = NULL;
	SdmNode *labels = NULL;
	switch (args) {
	case ARGS_TYPE_NAME:
		name_or_index = sdm_pop_kind (d, K_PrivateDeclName);
		ptype = sdm_pop_kind (d, K_Type);
		labels = sdm_pop_function_param_labels (d, ptype);
		break;
	case ARGS_TYPE_INDEX:
		name_or_index = sdm_index_node (d);
		ptype = sdm_pop_kind (d, K_Type);
		break;
	case ARGS_INDEX:
		name_or_index = sdm_index_node (d);
		break;
	default:
		break;
	}
	SdmNode *e = sdm_with (d, kind, sdm_pop_context (d));
	switch (args) {
	case ARGS_INDEX:
		e = sdm_add (e, name_or_index);
		break;
	case ARGS_TYPE_NAME:
		sdm_add_opt (e, labels);
		e = sdm_add (e, ptype);
		sdm_add_opt (e, name_or_index);
		break;
	case ARGS_TYPE_INDEX:
		e = sdm_add (e, name_or_index);
		e = sdm_add (e, ptype);
		break;
	default:
		break;
	}
	return e;
}

static SdmNode *sdm_local_identifier(Sdm *d) {
	if (sdm_nextif (d, 'L')) {
		SdmNode *disc = sdm_pop_kind (d, K_Identifier);
		SdmNode *name = sdm_pop_if (d, is_decl_name);
		return sdm_with2 (d, K_PrivateDeclName, disc, name);
	}
	if (sdm_nextif (d, 'l')) {
		return sdm_with (d, K_PrivateDeclName, sdm_pop_kind (d, K_Identifier));
	}
	char c = sdm_peek (d);
	if ((c >= 'a' && c <= 'j') || (c >= 'A' && c <= 'J')) {
		sdm_next (d);
		SdmNode *kindn = sdm_text (d, K_Identifier, &c, 1);
		return sdm_with2 (d, K_RelatedEntityDeclName, kindn, sdm_pop (d));
	}
	SdmNode *disc = sdm_index_node (d);
	SdmNode *name = sdm_pop_if (d, is_decl_name);
	return sdm_with2 (d, K_LocalDeclName, disc, name);
}

static SdmNode *sdm_extension(Sdm *d) {
	SdmNode *sig = sdm_pop_kind (d, K_DependentGenericSignature);
	SdmNode *mod = sdm_pop_module (d);
	SdmNode *type = sdm_pop_type_and_get_any_generic (d);
	SdmNode *ext = sdm_with2 (d, K_Extension, mod, type);
	if (sig) {
		ext = sdm_add (ext, sig);
	}
	return ext;
}

static SdmNode *sdm_bound_generic_args(Sdm *d, SdmNode *nominal, SdmNode **lists, int nlists, int li) {
	if (!nominal || li >= nlists) {
		return NULL;
	}
	if (nominal->kind == K_TypeSymbolicReference) {
		SdmNode *rest = sdm_new (d, K_TypeList);
		int i, j;
		for (i = nlists - 1; i >= li; i--) {
			for (j = 0; j < lists[i]->nkids; j++) {
				sdm_add (rest, lists[i]->kids[j]);
			}
		}
		return sdm_with2 (d, K_BoundGenericOtherType, sdm_type (d, nominal), rest);
	}
	if (nominal->nkids == 0) {
		return NULL;
	}
	SdmNode *ctx = nominal->kids[0];
	bool consumes = true;
	switch (nominal->kind) {
	case K_Variable:
	case K_ExplicitClosure:
	case K_Subscript:
		consumes = false;
		break;
	}
	SdmNode *args = lists[li];
	if (consumes) {
		li++;
	}
	if (li < nlists) {
		SdmNode *parent = NULL;
		if (ctx->kind == K_Extension) {
			parent = sdm_bound_generic_args (d, sdm_kid (ctx, 1), lists, nlists, li);
			parent = sdm_with2 (d, K_Extension, sdm_kid (ctx, 0), parent);
			if (parent && ctx->nkids == 3) {
				sdm_add (parent, ctx->kids[2]);
			}
		} else {
			parent = sdm_bound_generic_args (d, ctx, lists, nlists, li);
		}
		SdmNode *nn = sdm_with (d, nominal->kind, parent);
		if (!nn) {
			return NULL;
		}
		int i;
		for (i = 1; i < nominal->nkids; i++) {
			sdm_add (nn, nominal->kids[i]);
		}
		nominal = nn;
	}
	if (!consumes || args->nkids == 0) {
		return nominal;
	}
	int kind;
	switch (nominal->kind) {
	case K_Class: kind = K_BoundGenericClass; break;
	case K_Protocol: kind = K_BoundGenericProtocol; break;
	case K_Structure: kind = K_BoundGenericStructure; break;
	case K_Enum: kind = K_BoundGenericEnum; break;
	case K_OtherNominalType: kind = K_BoundGenericOtherNominalType; break;
	case K_TypeAlias: kind = K_BoundGenericTypeAlias; break;
	case K_Function:
	case K_Constructor:
		return sdm_with2 (d, K_BoundGenericFunction, nominal, args);
	default:
		return NULL;
	}
	return sdm_with2 (d, kind, sdm_type (d, nominal), args);
}

static SdmNode *sdm_pop_retroactive_conformances(Sdm *d);

static bool sdm_bound_generics(Sdm *d, SdmNode ***lists, int *nlists, SdmNode **retro) {
	*retro = sdm_pop_retroactive_conformances (d);
	int cap = 0;
	for (;;) {
		if (!sdm_grow (lists, nlists, &cap)) {
			return false;
		}
		SdmNode *tl = sdm_new (d, K_TypeList);
		if (!tl) {
			return false;
		}
		(*lists)[(*nlists)++] = tl;
		SdmNode *ty;
		while ((ty = sdm_pop_kind (d, K_Type))) {
			sdm_add (tl, ty);
		}
		sdm_reverse (tl, 0);
		if (sdm_pop_kind (d, K_EmptyList)) {
			break;
		}
		if (!sdm_pop_kind (d, K_FirstElementMarker)) {
			return false;
		}
	}
	return true;
}

static SdmNode *sdm_bound_generic_type(Sdm *d) {
	SdmNode **lists = NULL;
	int nlists = 0;
	SdmNode *retro = NULL;
	SdmNode *res = NULL;
	if (sdm_bound_generics (d, &lists, &nlists, &retro)) {
		SdmNode *nominal = sdm_pop_type_and_get_any_generic (d);
		SdmNode *bound = sdm_bound_generic_args (d, nominal, lists, nlists, 0);
		if (bound) {
			sdm_add_opt (bound, retro);
			res = sdm_type (d, bound);
			sdm_addsub (d, res);
		}
	}
	free (lists);
	return res;
}

static SdmNode *sdm_pop_tuple(Sdm *d) {
	SdmNode *root = sdm_new (d, K_Tuple);
	if (!root) {
		return NULL;
	}
	if (!sdm_pop_kind (d, K_EmptyList)) {
		bool first = false;
		do {
			first = sdm_pop_kind (d, K_FirstElementMarker) != NULL;
			SdmNode *elem = sdm_new (d, K_TupleElement);
			if (!elem) {
				return NULL;
			}
			sdm_add_opt (elem, sdm_pop_kind (d, K_VariadicMarker));
			SdmNode *id = sdm_pop_kind (d, K_Identifier);
			if (id) {
				sdm_add (elem, sdm_text (d, K_TupleElementName, id->text, -1));
			}
			SdmNode *ty = sdm_pop_kind (d, K_Type);
			if (!ty) {
				return NULL;
			}
			sdm_add (elem, ty);
			sdm_add (root, elem);
		} while (!first);
		sdm_reverse (root, 0);
	}
	return sdm_type (d, root);
}

static SdmNode *sdm_pop_type_list(Sdm *d) {
	SdmNode *root = sdm_new (d, K_TypeList);
	if (!root) {
		return NULL;
	}
	if (!sdm_pop_kind (d, K_EmptyList)) {
		bool first = false;
		do {
			first = sdm_pop_kind (d, K_FirstElementMarker) != NULL;
			SdmNode *ty = sdm_pop_kind (d, K_Type);
			if (!ty) {
				return NULL;
			}
			sdm_add (root, ty);
		} while (!first);
		sdm_reverse (root, 0);
	}
	return root;
}

static bool is_protocol_node(SdmNode *n) {
	while (n && n->kind == K_Type) {
		n = sdm_kid (n, 0);
	}
	return n && (n->kind == K_Protocol || n->kind == K_TypeSymbolicReference);
}

static SdmNode *sdm_pop_protocol(Sdm *d) {
	SdmNode *ty = sdm_pop_kind (d, K_Type);
	if (ty) {
		return is_protocol_node (ty)? ty: NULL;
	}
	SdmNode *sym = sdm_pop_kind (d, K_TypeSymbolicReference);
	if (sym) {
		return sym;
	}
	SdmNode *name = sdm_pop_if (d, is_decl_name);
	SdmNode *ctx = sdm_pop_context (d);
	return sdm_type (d, sdm_with2 (d, K_Protocol, ctx, name));
}

static SdmNode *sdm_protocol_list(Sdm *d) {
	SdmNode *tl = sdm_new (d, K_TypeList);
	SdmNode *pl = sdm_with (d, K_ProtocolList, tl);
	if (!pl) {
		return NULL;
	}
	if (!sdm_pop_kind (d, K_EmptyList)) {
		bool first = false;
		do {
			first = sdm_pop_kind (d, K_FirstElementMarker) != NULL;
			SdmNode *proto = sdm_pop_protocol (d);
			if (!proto) {
				return NULL;
			}
			sdm_add (tl, proto);
		} while (!first);
		sdm_reverse (tl, 0);
	}
	return pl;
}

static SdmNode *sdm_generic_param(Sdm *d, ut64 depth, ut64 index) {
	SdmNode *n = sdm_new (d, K_DependentGenericParamType);
	if (n) {
		n->index = depth;
		n->has_index = true;
		// keep the param index in the text slot to avoid a second field
		n->text = r_str_newf ("%" PFMT64u, index);
	}
	return n;
}

static SdmNode *sdm_generic_param_index(Sdm *d) {
	if (sdm_nextif (d, 'd')) {
		int depth = sdm_index (d);
		int index = depth >= 0? sdm_index (d): -1;
		return (depth >= 0 && index >= 0)? sdm_generic_param (d, depth + 1, index): NULL;
	}
	if (sdm_nextif (d, 'z')) {
		return sdm_generic_param (d, 0, 0);
	}
	int index = sdm_index (d);
	return index >= 0? sdm_generic_param (d, 0, index + 1): NULL;
}

static SdmNode *sdm_pop_assoc_type_name(Sdm *d) {
	SdmNode *proto = sdm_pop_kind (d, K_Type);
	if (proto && !is_protocol_node (proto)) {
		return NULL;
	}
	if (!proto) {
		proto = sdm_pop_kind (d, K_TypeSymbolicReference);
	}
	SdmNode *id = sdm_pop_kind (d, K_Identifier);
	SdmNode *at = sdm_change_kind (d, id, K_DependentAssociatedTypeRef);
	sdm_add_opt (at, proto);
	return at;
}

static SdmNode *sdm_assoc_type_simple(Sdm *d, SdmNode *base) {
	SdmNode *name = sdm_pop_assoc_type_name (d);
	SdmNode *bt = base? sdm_type (d, base): sdm_pop_kind (d, K_Type);
	return sdm_type (d, sdm_with2 (d, K_DependentMemberType, bt, name));
}

static SdmNode *sdm_assoc_type_compound(Sdm *d, SdmNode *base) {
	SdmNode *names[16];
	int n = 0;
	bool first = false;
	do {
		first = sdm_pop_kind (d, K_FirstElementMarker) != NULL;
		SdmNode *name = sdm_pop_assoc_type_name (d);
		if (!name || n >= 16) {
			return NULL;
		}
		names[n++] = name;
	} while (!first);
	SdmNode *bt = base? sdm_type (d, base): sdm_pop_kind (d, K_Type);
	while (n > 0) {
		bt = sdm_type (d, sdm_with2 (d, K_DependentMemberType, bt, names[--n]));
	}
	return bt;
}

static SdmNode *sdm_archetype(Sdm *d) {
	switch (sdm_next (d)) {
	case 'a': {
		SdmNode *id = sdm_pop_kind (d, K_Identifier);
		SdmNode *arch = sdm_pop_type_and_get_child (d);
		SdmNode *t = sdm_type (d, sdm_with2 (d, K_DependentMemberType, sdm_type (d, arch), id));
		sdm_addsub (d, t);
		return t;
	}
	case 'O':
		return sdm_with (d, K_OpaqueReturnTypeOf, sdm_pop_context (d));
	case 'o': {
		int index = sdm_index (d);
		if (index < 0) {
			return NULL;
		}
		SdmNode **lists = NULL;
		int nlists = 0;
		SdmNode *retro = NULL;
		SdmNode *res = NULL;
		if (sdm_bound_generics (d, &lists, &nlists, &retro)) {
			SdmNode *name = sdm_pop (d);
			SdmNode *opaque = sdm_with2 (d, K_OpaqueType, name, sdm_idx (d, K_Index, index));
			SdmNode *bound = sdm_new (d, K_TypeList);
			int i, j;
			for (i = nlists - 1; bound && i >= 0; i--) {
				for (j = 0; j < lists[i]->nkids; j++) {
					sdm_add (bound, lists[i]->kids[j]);
				}
			}
			opaque = sdm_add (opaque, bound);
			sdm_add_opt (opaque, retro);
			res = sdm_type (d, opaque);
			sdm_addsub (d, res);
		}
		free (lists);
		return res;
	}
	case 'r':
		return sdm_type (d, sdm_new (d, K_OpaqueReturnType));
	case 'p': {
		SdmNode *count = sdm_pop_type_and_get_child (d);
		SdmNode *pattern = sdm_pop_type_and_get_child (d);
		return sdm_type (d, sdm_with2 (d, K_PackExpansion, sdm_type (d, pattern), sdm_type (d, count)));
	}
	case 'P': {
		SdmNode *list = sdm_pop_type_list (d);
		return list? sdm_type (d, sdm_change_kind (d, list, K_Pack)): NULL;
	}
	case 'R': {
		int index = sdm_index (d);
		if (index < 0) {
			return NULL;
		}
		return sdm_type (d, sdm_with (d, K_OpaqueReturnType, sdm_idx (d, K_OpaqueReturnTypeIndex, index)));
	}
	case 'x': {
		SdmNode *t = sdm_assoc_type_simple (d, NULL);
		sdm_addsub (d, t);
		return t;
	}
	case 'X': {
		SdmNode *t = sdm_assoc_type_compound (d, NULL);
		sdm_addsub (d, t);
		return t;
	}
	case 'y': {
		SdmNode *gp = sdm_generic_param_index (d);
		SdmNode *t = gp? sdm_assoc_type_simple (d, gp): NULL;
		sdm_addsub (d, t);
		return t;
	}
	case 'Y': {
		SdmNode *gp = sdm_generic_param_index (d);
		SdmNode *t = gp? sdm_assoc_type_compound (d, gp): NULL;
		sdm_addsub (d, t);
		return t;
	}
	case 'z': {
		SdmNode *t = sdm_assoc_type_simple (d, sdm_generic_param (d, 0, 0));
		sdm_addsub (d, t);
		return t;
	}
	case 'Z': {
		SdmNode *t = sdm_assoc_type_compound (d, sdm_generic_param (d, 0, 0));
		sdm_addsub (d, t);
		return t;
	}
	}
	return NULL;
}

static SdmNode *sdm_generic_signature(Sdm *d, bool counts) {
	SdmNode *sig = sdm_new (d, K_DependentGenericSignature);
	if (!sig) {
		return NULL;
	}
	if (counts) {
		while (!sdm_nextif (d, 'l')) {
			int count = 0;
			if (!sdm_nextif (d, 'z')) {
				count = sdm_index (d) + 1;
			}
			if (count < 0) {
				return NULL;
			}
			sdm_add (sig, sdm_idx (d, K_DependentGenericParamCount, count));
		}
	} else {
		sdm_add (sig, sdm_idx (d, K_DependentGenericParamCount, 1));
	}
	int ncounts = sig->nkids;
	SdmNode *req;
	while ((req = sdm_pop_if (d, is_requirement))) {
		sdm_add (sig, req);
	}
	sdm_reverse (sig, ncounts);
	return sig;
}

static SdmNode *sdm_generic_requirement(Sdm *d) {
	enum { T_GENERIC, T_ASSOC, T_COMPOUND, T_SUBST } tk = T_GENERIC;
	enum { C_PROTOCOL, C_BASECLASS, C_SAMETYPE, C_LAYOUT, C_PACK } ck = C_PROTOCOL;
	switch (sdm_next (d)) {
	case 'v': ck = C_PACK; tk = T_GENERIC; break;
	case 'c': ck = C_BASECLASS; tk = T_ASSOC; break;
	case 'C': ck = C_BASECLASS; tk = T_COMPOUND; break;
	case 'b': ck = C_BASECLASS; tk = T_GENERIC; break;
	case 'B': ck = C_BASECLASS; tk = T_SUBST; break;
	case 't': ck = C_SAMETYPE; tk = T_ASSOC; break;
	case 'T': ck = C_SAMETYPE; tk = T_COMPOUND; break;
	case 's': ck = C_SAMETYPE; tk = T_GENERIC; break;
	case 'S': ck = C_SAMETYPE; tk = T_SUBST; break;
	case 'm': ck = C_LAYOUT; tk = T_ASSOC; break;
	case 'M': ck = C_LAYOUT; tk = T_COMPOUND; break;
	case 'l': ck = C_LAYOUT; tk = T_GENERIC; break;
	case 'L': ck = C_LAYOUT; tk = T_SUBST; break;
	case 'p': ck = C_PROTOCOL; tk = T_ASSOC; break;
	case 'P': ck = C_PROTOCOL; tk = T_COMPOUND; break;
	case 'Q': ck = C_PROTOCOL; tk = T_SUBST; break;
	case 'h':
	case 'i':
	case 'I':
	case 'V':
		return NULL;
	default:
		d->pos--;
		break;
	}
	SdmNode *cty = NULL;
	switch (tk) {
	case T_GENERIC:
		cty = sdm_type (d, sdm_generic_param_index (d));
		break;
	case T_ASSOC: {
		SdmNode *gp = sdm_generic_param_index (d);
		cty = gp? sdm_assoc_type_simple (d, gp): NULL;
		sdm_addsub (d, cty);
		break;
	}
	case T_COMPOUND: {
		SdmNode *gp = sdm_generic_param_index (d);
		cty = gp? sdm_assoc_type_compound (d, gp): NULL;
		sdm_addsub (d, cty);
		break;
	}
	case T_SUBST:
		cty = sdm_pop_kind (d, K_Type);
		break;
	}
	switch (ck) {
	case C_PACK:
		return sdm_with (d, K_DependentGenericParamPackMarker, cty);
	case C_PROTOCOL:
		return sdm_with2 (d, K_DependentGenericConformanceRequirement, cty, sdm_pop_protocol (d));
	case C_BASECLASS:
		return sdm_with2 (d, K_DependentGenericConformanceRequirement, cty, sdm_pop_kind (d, K_Type));
	case C_SAMETYPE:
		return sdm_with2 (d, K_DependentGenericSameTypeRequirement, cty, sdm_pop_kind (d, K_Type));
	case C_LAYOUT: {
		char c = sdm_next (d);
		const char *name = NULL;
		SdmNode *size = NULL;
		SdmNode *align = NULL;
		switch (c) {
		case 'U': name = "_UnknownLayout"; break;
		case 'R': name = "_RefCountedObject"; break;
		case 'N': name = "_NativeRefCountedObject"; break;
		case 'C': name = "AnyObject"; break;
		case 'D': name = "_NativeClass"; break;
		case 'T': name = "_Trivial"; break;
		case 'B': name = "_BridgeObject"; break;
		case 'E':
		case 'M':
			size = sdm_index_node (d);
			align = sdm_index_node (d);
			name = c == 'E'? "_Trivial": "_TrivialAtMost";
			break;
		case 'e':
		case 'm':
		case 'S':
			size = sdm_index_node (d);
			name = c == 'e'? "_Trivial": c == 'm'? "_TrivialAtMost": "_TrivialStride";
			break;
		default:
			return NULL;
		}
		SdmNode *req = sdm_with2 (d, K_DependentGenericLayoutRequirement, cty, sdm_text (d, K_Identifier, name, -1));
		sdm_add_opt (req, size);
		sdm_add_opt (req, align);
		return req;
	}
	}
	return NULL;
}

static SdmNode *sdm_pop_protocol_conformance(Sdm *d) {
	SdmNode *sig = sdm_pop_kind (d, K_DependentGenericSignature);
	SdmNode *mod = sdm_pop_module (d);
	SdmNode *proto = sdm_pop_protocol (d);
	SdmNode *type = sdm_pop_kind (d, K_Type);
	if (!type) {
		return NULL;
	}
	if (sig) {
		type = sdm_type (d, sdm_with2 (d, K_DependentGenericType, sig, type));
	}
	return sdm_with3 (d, K_ProtocolConformance, type, proto, mod);
}

static bool is_any_conformance(int k) {
	switch (k) {
	case K_ConcreteProtocolConformance:
	case K_DependentProtocolConformanceRoot:
	case K_DependentProtocolConformanceInherited:
	case K_DependentProtocolConformanceAssociated:
		return true;
	}
	return false;
}

static SdmNode *sdm_pop_retroactive_conformances(Sdm *d) {
	SdmNode *list = NULL;
	SdmNode *c;
	while ((c = sdm_pop_kind (d, K_RetroactiveConformance))) {
		if (!list) {
			list = sdm_new (d, K_TypeList);
		}
		sdm_add (list, c);
	}
	if (list) {
		sdm_reverse (list, 0);
	}
	return list;
}

static SdmNode *sdm_pop_any_conformance_list(Sdm *d) {
	SdmNode *list = sdm_new (d, K_AnyProtocolConformanceList);
	if (!list) {
		return NULL;
	}
	if (!sdm_pop_kind (d, K_EmptyList)) {
		bool first = false;
		do {
			first = sdm_pop_kind (d, K_FirstElementMarker) != NULL;
			SdmNode *c = sdm_pop_if (d, is_any_conformance);
			if (!c) {
				return NULL;
			}
			sdm_add (list, c);
		} while (!first);
		sdm_reverse (list, 0);
	}
	return list;
}

static SdmNode *sdm_concrete_conformance(Sdm *d) {
	SdmNode *conds = sdm_pop_any_conformance_list (d);
	SdmNode *ref = sdm_pop_kind (d, K_ProtocolConformanceRefInTypeModule);
	if (!ref) {
		ref = sdm_pop_kind (d, K_ProtocolConformanceRefInProtocolModule);
	}
	if (!ref) {
		SdmNode *mod = sdm_pop_module (d);
		SdmNode *proto = sdm_pop_protocol (d);
		ref = sdm_with2 (d, K_ProtocolConformanceRefInOtherModule, proto, mod);
	}
	SdmNode *type = sdm_pop_kind (d, K_Type);
	return sdm_with3 (d, K_ConcreteProtocolConformance, type, ref, conds);
}

static SdmNode *sdm_dependent_conformance_index(Sdm *d) {
	int index = sdm_index (d);
	if (index < 0) {
		return NULL;
	}
	return sdm_idx (d, K_Index, index == 1? 0: index - 2);
}

static SdmNode *sdm_operator_H(Sdm *d) {
	switch (sdm_next (d)) {
	case 'C':
		return sdm_concrete_conformance (d);
	case 'D': {
		SdmNode *idx = sdm_dependent_conformance_index (d);
		SdmNode *proto = sdm_pop_protocol (d);
		SdmNode *type = sdm_pop_kind (d, K_Type);
		return sdm_add (sdm_with2 (d, K_DependentProtocolConformanceRoot, type, proto), idx);
	}
	case 'I': {
		SdmNode *idx = sdm_dependent_conformance_index (d);
		SdmNode *proto = sdm_pop_protocol (d);
		SdmNode *base = sdm_pop_if (d, is_any_conformance);
		return sdm_add (sdm_with2 (d, K_DependentProtocolConformanceInherited, base, proto), idx);
	}
	case 'A': {
		SdmNode *idx = sdm_dependent_conformance_index (d);
		SdmNode *proto = sdm_pop_protocol (d);
		SdmNode *assoc = sdm_pop_kind (d, K_Type);
		SdmNode *base = sdm_pop_if (d, is_any_conformance);
		return sdm_add (sdm_with3 (d, K_DependentProtocolConformanceAssociated, base, assoc, proto), idx);
	}
	case 'P':
		return sdm_with (d, K_ProtocolConformanceRefInTypeModule, sdm_pop_protocol (d));
	case 'p':
		return sdm_with (d, K_ProtocolConformanceRefInProtocolModule, sdm_pop_protocol (d));
	case 'c':
		return sdm_with (d, K_ProtocolConformanceDescriptorRecord, sdm_pop_protocol_conformance (d));
	case 'n':
		return sdm_with (d, K_NominalTypeDescriptorRecord, sdm_pop_kind (d, K_Type));
	case 'o':
		return sdm_with (d, K_OpaqueTypeDescriptorRecord, sdm_pop (d));
	case 'r':
		return sdm_with (d, K_ProtocolDescriptorRecord, sdm_pop_protocol (d));
	case 'F':
		return sdm_new (d, K_AccessibleFunctionRecord);
	}
	d->pos -= 2;
	return sdm_identifier (d);
}

static SdmNode *sdm_spec_attributes(Sdm *d, int kind) {
	sdm_nextif (d, 'm');
	bool serialized = sdm_nextif (d, 'q');
	int pass = sdm_next (d) - '0';
	if (pass < 0 || pass > 9) {
		return NULL;
	}
	SdmNode *spec = sdm_new (d, kind);
	if (serialized) {
		sdm_add (spec, sdm_new (d, K_IsSerialized));
	}
	sdm_add (spec, sdm_idx (d, K_SpecializationPassID, pass));
	return spec;
}

static SdmNode *sdm_generic_specialization(Sdm *d, int kind) {
	SdmNode *spec = sdm_spec_attributes (d, kind);
	SdmNode *list = spec? sdm_pop_type_list (d): NULL;
	if (!list) {
		return NULL;
	}
	int i;
	for (i = 0; i < list->nkids; i++) {
		sdm_add (spec, sdm_with (d, K_GenericSpecializationParam, list->kids[i]));
	}
	return spec;
}

enum {
	FSP_ConstantPropFunction = 0,
	FSP_ConstantPropGlobal = 1,
	FSP_ConstantPropInteger = 2,
	FSP_ConstantPropFloat = 3,
	FSP_ConstantPropString = 4,
	FSP_ClosureProp = 5,
	FSP_BoxToValue = 6,
	FSP_BoxToStack = 7,
	FSP_InOutToOut = 8,
	FSP_ConstantPropKeyPath = 9,
	FSP_ClosurePropEscaping = 11,
	FSP_Dead = 1 << 6,
	FSP_OwnedToGuaranteed = 1 << 7,
	FSP_SROA = 1 << 8,
	FSP_GuaranteedToOwned = 1 << 9,
	FSP_ExistentialToGeneric = 1 << 10,
};

static SdmNode *sdm_func_spec_param(Sdm *d, int kind) {
	SdmNode *param = sdm_new (d, kind);
	if (!param) {
		return NULL;
	}
	ut64 value = 0;
	switch (sdm_next (d)) {
	case 'n':
		return param;
	case 'c':
		return sdm_add (param, sdm_idx (d, K_FunctionSignatureSpecializationParamKind, FSP_ClosureProp));
	case 'E':
		return sdm_add (param, sdm_idx (d, K_FunctionSignatureSpecializationParamKind, FSP_ClosurePropEscaping));
	case 'p':
		switch (sdm_next (d)) {
		case 'f':
			return sdm_add (param, sdm_idx (d, K_FunctionSignatureSpecializationParamKind, FSP_ConstantPropFunction));
		case 'g':
			return sdm_add (param, sdm_idx (d, K_FunctionSignatureSpecializationParamKind, FSP_ConstantPropGlobal));
		case 'i':
		case 'd': {
			const bool isint = d->s[d->pos - 1] == 'i';
			const size_t start = d->pos;
			if (sdm_natural (d) < 0) {
				return NULL;
			}
			sdm_add (param, sdm_idx (d, K_FunctionSignatureSpecializationParamKind,
				isint? FSP_ConstantPropInteger: FSP_ConstantPropFloat));
			return sdm_add (param, sdm_text (d, K_FunctionSignatureSpecializationParamPayload, d->s + start, d->pos - start));
		}
		case 's':
			if (!strchr ("bwc", sdm_next (d))) {
				return NULL;
			}
			return sdm_add (param, sdm_idx (d, K_FunctionSignatureSpecializationParamKind, FSP_ConstantPropString));
		case 'k':
			return sdm_add (param, sdm_idx (d, K_FunctionSignatureSpecializationParamKind, FSP_ConstantPropKeyPath));
		}
		return NULL;
	case 'e':
		value = FSP_ExistentialToGeneric;
		if (sdm_nextif (d, 'D')) {
			value |= FSP_Dead;
		}
		if (sdm_nextif (d, 'G')) {
			value |= FSP_OwnedToGuaranteed;
		}
		if (sdm_nextif (d, 'O')) {
			value |= FSP_GuaranteedToOwned;
		}
		if (sdm_nextif (d, 'X')) {
			value |= FSP_SROA;
		}
		break;
	case 'd':
		value = FSP_Dead;
		if (sdm_nextif (d, 'G')) {
			value |= FSP_OwnedToGuaranteed;
		}
		if (sdm_nextif (d, 'O')) {
			value |= FSP_GuaranteedToOwned;
		}
		if (sdm_nextif (d, 'X')) {
			value |= FSP_SROA;
		}
		break;
	case 'g':
		value = FSP_OwnedToGuaranteed;
		if (sdm_nextif (d, 'X')) {
			value |= FSP_SROA;
		}
		break;
	case 'o':
		value = FSP_GuaranteedToOwned;
		if (sdm_nextif (d, 'X')) {
			value |= FSP_SROA;
		}
		break;
	case 'x':
		value = FSP_SROA;
		break;
	case 'i':
		value = FSP_BoxToValue;
		break;
	case 's':
		value = FSP_BoxToStack;
		break;
	case 'r':
		value = FSP_InOutToOut;
		break;
	default:
		return NULL;
	}
	return sdm_add (param, sdm_idx (d, K_FunctionSignatureSpecializationParamKind, value));
}

static SdmNode *sdm_function_specialization(Sdm *d) {
	SdmNode *spec = sdm_spec_attributes (d, K_FunctionSignatureSpecialization);
	while (spec && !sdm_nextif (d, '_')) {
		spec = sdm_add (spec, sdm_func_spec_param (d, K_FunctionSignatureSpecializationParam));
	}
	if (spec && !sdm_nextif (d, 'n')) {
		spec = sdm_add (spec, sdm_func_spec_param (d, K_FunctionSignatureSpecializationReturn));
	}
	if (!spec) {
		return NULL;
	}
	// closure and constant propagated params take their payload from the stack
	int i;
	for (i = spec->nkids - 1; i >= 0; i--) {
		SdmNode *param = spec->kids[i];
		if (param->kind != K_FunctionSignatureSpecializationParam || !param->nkids) {
			continue;
		}
		ut64 pk = param->kids[0]->index;
		switch (pk) {
		case FSP_ConstantPropFunction:
		case FSP_ConstantPropGlobal:
		case FSP_ConstantPropString:
		case FSP_ConstantPropKeyPath:
		case FSP_ClosurePropEscaping:
		case FSP_ClosureProp: {
			int fixed = param->nkids;
			SdmNode *ty;
			while ((ty = sdm_pop_kind (d, K_Type))) {
				if (pk != FSP_ClosureProp && pk != FSP_ClosurePropEscaping && pk != FSP_ConstantPropKeyPath) {
					return NULL;
				}
				sdm_add (param, ty);
			}
			SdmNode *name = sdm_pop_kind (d, K_Identifier);
			if (!name) {
				return NULL;
			}
			const char *text = name->text;
			if (pk == FSP_ConstantPropString && *text == '_') {
				text++;
			}
			sdm_add (param, sdm_text (d, K_FunctionSignatureSpecializationParamPayload, text, -1));
			sdm_reverse (param, fixed);
			break;
		}
		default:
			break;
		}
	}
	return spec;
}

static SdmNode *sdm_impl_param_convention(Sdm *d, int kind) {
	const char *attr = NULL;
	switch (sdm_next (d)) {
	case 'i': attr = "@in"; break;
	case 'c': attr = "@in_constant"; break;
	case 'l': attr = "@inout"; break;
	case 'b': attr = "@inout_aliasable"; break;
	case 'n': attr = "@in_guaranteed"; break;
	case 'X': attr = "@in_cxx"; break;
	case 'x': attr = "@owned"; break;
	case 'g': attr = "@guaranteed"; break;
	case 'e': attr = "@deallocating"; break;
	case 'y': attr = "@unowned"; break;
	case 'v': attr = "@pack_owned"; break;
	case 'p': attr = "@pack_guaranteed"; break;
	case 'm': attr = "@pack_inout"; break;
	default:
		d->pos--;
		return NULL;
	}
	return sdm_with (d, kind, sdm_text (d, K_ImplConvention, attr, -1));
}

static SdmNode *sdm_impl_result_convention(Sdm *d, int kind) {
	const char *attr = NULL;
	switch (sdm_next (d)) {
	case 'r': attr = "@out"; break;
	case 'o': attr = "@owned"; break;
	case 'd': attr = "@unowned"; break;
	case 'u': attr = "@unowned_inner_pointer"; break;
	case 'a': attr = "@autoreleased"; break;
	case 'k': attr = "@pack_out"; break;
	default:
		d->pos--;
		return NULL;
	}
	return sdm_with (d, kind, sdm_text (d, K_ImplConvention, attr, -1));
}

static SdmNode *sdm_impl_function_type(Sdm *d) {
	SdmNode *type = sdm_new (d, K_ImplFunctionType);
	if (!type) {
		return NULL;
	}
	if (sdm_nextif (d, 's')) {
		SdmNode *subs = sdm_pop_type_list (d);
		SdmNode *sig = sdm_pop_kind (d, K_DependentGenericSignature);
		if (!subs || !sig) {
			return NULL;
		}
		sdm_add (type, sdm_with2 (d, K_ImplPatternSubstitutions, sig, subs));
	}
	if (sdm_nextif (d, 'I')) {
		SdmNode *subs = sdm_pop_type_list (d);
		if (!subs) {
			return NULL;
		}
		sdm_add (type, sdm_with (d, K_ImplInvocationSubstitutions, subs));
	}
	SdmNode *sig = sdm_pop_kind (d, K_DependentGenericSignature);
	if (sig && sdm_nextif (d, 'P')) {
		sig = sdm_change_kind (d, sig, K_DependentGenericSignature);
	}
	if (sdm_nextif (d, 'e')) {
		sdm_add (type, sdm_text (d, K_ImplEscaping, "@escaping", -1));
	}
	if (sdm_nextif (d, 'N')) {
		sdm_add (type, sdm_text (d, K_ImplFunctionAttribute, "@caller_isolated", -1));
	}
	if (sdm_nextif (d, 'A')) {
		sdm_add (type, sdm_text (d, K_ImplFunctionAttribute, "@isolated(any)", -1));
	}
	const char *cattr = NULL;
	switch (sdm_next (d)) {
	case 'y': cattr = "@callee_unowned"; break;
	case 'g': cattr = "@callee_guaranteed"; break;
	case 'x': cattr = "@callee_owned"; break;
	case 't': cattr = "@convention(thin)"; break;
	default:
		return NULL;
	}
	sdm_add (type, sdm_text (d, K_ImplConvention, cattr, -1));
	const char *fattr = NULL;
	switch (sdm_next (d)) {
	case 'B': fattr = "block"; break;
	case 'C': fattr = "c"; break;
	case 'z': return NULL;
	case 'M': fattr = "method"; break;
	case 'O': fattr = "objc_method"; break;
	case 'K': fattr = "closure"; break;
	case 'W': fattr = "witness_method"; break;
	default:
		d->pos--;
		break;
	}
	if (fattr) {
		sdm_add (type, sdm_with (d, K_ImplFunctionConvention, sdm_text (d, K_ImplFunctionConventionName, fattr, -1)));
	}
	if (sdm_nextif (d, 'h')) {
		sdm_add (type, sdm_text (d, K_ImplFunctionAttribute, "@Sendable", -1));
	}
	if (sdm_nextif (d, 'H')) {
		sdm_add (type, sdm_text (d, K_ImplFunctionAttribute, "@async", -1));
	}
	if (sdm_nextif (d, 'T')) {
		sdm_add (type, sdm_new (d, K_ImplSendingResult));
	}
	sdm_add_opt (type, sig);
	int nparams = 0;
	SdmNode *param;
	while ((param = sdm_impl_param_convention (d, K_ImplParameter))) {
		sdm_add (type, param);
		if (sdm_nextif (d, 'T')) {
			sdm_add (param, sdm_new (d, K_ImplParameterSending));
		}
		sdm_nextif (d, 'I');
		sdm_nextif (d, 'L');
		nparams++;
	}
	int nresults = 0;
	SdmNode *res;
	for (;;) {
		res = sdm_impl_result_convention (d, K_ImplResult);
		if (!res) {
			if (sdm_nextif (d, 'Y')) {
				res = sdm_impl_param_convention (d, K_ImplYield);
				if (!res) {
					return NULL;
				}
			} else if (sdm_nextif (d, 'z')) {
				res = sdm_impl_result_convention (d, K_ImplErrorResult);
				if (!res) {
					return NULL;
				}
			} else {
				break;
			}
		}
		sdm_add (type, res);
		nresults++;
	}
	if (!sdm_nextif (d, '_')) {
		return NULL;
	}
	int count = nparams + nresults;
	// types come from the stack in reverse order
	int i = type->nkids - 1;
	for (; count > 0 && i >= 0; i--) {
		SdmNode *k = type->kids[i];
		if (k->kind != K_ImplParameter && k->kind != K_ImplResult
				&& k->kind != K_ImplYield && k->kind != K_ImplErrorResult) {
			continue;
		}
		SdmNode *ty = sdm_pop_kind (d, K_Type);
		if (!ty) {
			return NULL;
		}
		sdm_add (k, ty);
		count--;
	}
	return sdm_type (d, type);
}

static SdmNode *sdm_thunk_or_specialization(Sdm *d) {
	char c = sdm_next (d);
	switch (c) {
	case 'c': return sdm_with (d, K_CurryThunk, sdm_pop_if (d, is_entity));
	case 'j': return sdm_with (d, K_DispatchThunk, sdm_pop_if (d, is_entity));
	case 'q': return sdm_with (d, K_MethodDescriptor, sdm_pop_if (d, is_entity));
	case 'o': return sdm_new (d, K_ObjCAttribute);
	case 'O': return sdm_new (d, K_NonObjCAttribute);
	case 'D': return sdm_new (d, K_DynamicAttribute);
	case 'd': return sdm_new (d, K_DirectMethodReferenceAttribute);
	case 'E': return sdm_new (d, K_DistributedThunk);
	case 'F': return sdm_new (d, K_DistributedAccessor);
	case 'a': return sdm_new (d, K_PartialApplyObjCForwarder);
	case 'A': return sdm_new (d, K_PartialApplyForwarder);
	case 'm': return sdm_new (d, K_MergedFunction);
	case 'X': return sdm_new (d, K_DynamicallyReplaceableFunctionVar);
	case 'x': return sdm_new (d, K_DynamicallyReplaceableFunctionKey);
	case 'I': return sdm_new (d, K_DynamicallyReplaceableFunctionImpl);
	case 'u': return sdm_new (d, K_AsyncFunctionPointer);
	case 'Y':
	case 'Q':
		return sdm_with (d, c == 'Q'? K_AsyncAwaitResumePartialFunction: K_AsyncSuspendResumePartialFunction, sdm_index_node (d));
	case 'C':
		return sdm_with (d, K_CoroutineContinuationPrototype, sdm_pop_kind (d, K_Type));
	case 'V': {
		SdmNode *base = sdm_pop_if (d, is_entity);
		SdmNode *derived = sdm_pop_if (d, is_entity);
		return sdm_with2 (d, K_VTableThunk, derived, base);
	}
	case 'v': {
		int idx = sdm_index (d);
		if (idx < 0) {
			return NULL;
		}
		return sdm_idx (d, sdm_nextif (d, 'r')? K_OutlinedReadOnlyObject: K_OutlinedVariable, idx);
	}
	case 'W': {
		SdmNode *entity = sdm_pop_if (d, is_entity);
		SdmNode *conf = sdm_pop_protocol_conformance (d);
		return sdm_with2 (d, K_ProtocolWitness, conf, entity);
	}
	case 'S':
		return sdm_with (d, K_ProtocolSelfConformanceWitness, sdm_pop_if (d, is_entity));
	case 'R':
	case 'r':
	case 'y': {
		int kind = c == 'R'? K_ReabstractionThunkHelper: c == 'y'? K_ReabstractionThunkHelperWithSelf: K_ReabstractionThunk;
		SdmNode *thunk = sdm_new (d, kind);
		SdmNode *sig = sdm_pop_kind (d, K_DependentGenericSignature);
		sdm_add_opt (thunk, sig);
		if (kind == K_ReabstractionThunkHelperWithSelf) {
			thunk = sdm_add (thunk, sdm_pop_kind (d, K_Type));
		}
		SdmNode *ty2 = sdm_pop_kind (d, K_Type);
		thunk = sdm_add (thunk, sdm_pop_kind (d, K_Type));
		return sdm_add (thunk, ty2);
	}
	case 'g': return sdm_generic_specialization (d, K_GenericSpecialization);
	case 'G': return sdm_generic_specialization (d, K_GenericSpecializationNotReAbstracted);
	case 't': {
		sdm_natural (d);
		while (sdm_nextif (d, 't')) {
			sdm_natural (d);
		}
		int kind = 0;
		switch (sdm_next (d)) {
		case 'g': kind = K_GenericSpecialization; break;
		case 'G': kind = K_GenericSpecializationNotReAbstracted; break;
		case 'B': kind = K_GenericSpecializationInResilienceDomain; break;
		default: return NULL;
		}
		return sdm_generic_specialization (d, kind);
	}
	case 'B': return sdm_generic_specialization (d, K_GenericSpecializationInResilienceDomain);
	case 's': return sdm_generic_specialization (d, K_GenericSpecializationPrespecialized);
	case 'i': return sdm_generic_specialization (d, K_InlinedGenericFunction);
	case 'p':
	case 'P': {
		SdmNode *spec = sdm_spec_attributes (d, c == 'p'? K_GenericPartialSpecialization: K_GenericPartialSpecializationNotReAbstracted);
		return sdm_add (spec, sdm_with (d, K_GenericSpecializationParam, sdm_pop_kind (d, K_Type)));
	}
	case 'f':
		return sdm_function_specialization (d);
	case 'b': {
		SdmNode *req = sdm_pop_protocol (d);
		SdmNode *proto = sdm_pop_protocol (d);
		return sdm_with2 (d, K_BaseConformanceDescriptor, proto, req);
	}
	case 'U': {
		SdmNode *actor = sdm_pop_kind (d, K_Type);
		SdmNode *thunk = sdm_pop (d);
		return sdm_with2 (d, K_ReabstractionThunkHelperWithGlobalActor, thunk, actor);
	}
	case 'l':
		return sdm_with (d, K_AssociatedTypeDescriptor, sdm_pop_assoc_type_name (d));
	case 'L':
		return sdm_with (d, K_ProtocolRequirementsBaseDescriptor, sdm_pop_protocol (d));
	case 'M':
		return sdm_with (d, K_DefaultAssociatedTypeMetadataAccessor, sdm_pop_assoc_type_name (d));
	case 'K':
	case 'k': {
		int kind = c == 'K'? K_KeyPathGetterThunkHelper: K_KeyPathSetterThunkHelper;
		bool isserialized = sdm_nextif (d, 'q');
		SdmNode *types[4];
		int n = 0;
		SdmNode *node = sdm_pop (d);
		if (!node || (node->kind != K_DependentGenericSignature && node->kind != K_Type)) {
			return NULL;
		}
		while (node && node->kind == K_Type && n < 4) {
			types[n++] = node;
			node = sdm_pop (d);
		}
		SdmNode *sig = NULL;
		if (node && node->kind == K_DependentGenericSignature) {
			sig = node;
		} else if (node) {
			sdm_push (d, node);
		}
		SdmNode *entity = sdm_pop_if (d, is_entity);
		SdmNode *res = sdm_with (d, kind, entity);
		sdm_add_opt (res, sig);
		while (res && n > 0) {
			sdm_add (res, types[--n]);
		}
		if (res && isserialized) {
			sdm_add (res, sdm_new (d, K_IsSerialized));
		}
		return res;
	}
	}
	return NULL;
}

static SdmNode *sdm_metatype(Sdm *d) {
	int kind = 0;
	switch (sdm_next (d)) {
	case 'a': kind = K_TypeMetadataAccessFunction; break;
	case 'b': kind = K_CanonicalSpecializedGenericTypeMetadataAccessFunction; break;
	case 'B': return sdm_with (d, K_ReflectionMetadataBuiltinDescriptor, sdm_pop_kind (d, K_Type));
	case 'c': return sdm_with (d, K_ProtocolConformanceDescriptor, sdm_pop_protocol_conformance (d));
	case 'C': {
		SdmNode *ty = sdm_pop_kind (d, K_Type);
		if (!ty || !ty->nkids || !is_any_generic (ty->kids[0]->kind)) {
			return NULL;
		}
		return sdm_with (d, K_ReflectionMetadataSuperclassDescriptor, ty->kids[0]);
	}
	case 'D':
	case 'd': kind = K_TypeMetadataDemanglingCache; break;
	case 'R': kind = K_TypeMetadataMangledNameRef; break;
	case 'A': return sdm_with (d, K_AssociatedTypeDescriptorRecord, sdm_pop_protocol_conformance (d));
	case 'X':
		switch (sdm_next (d)) {
		case 'E': return sdm_with (d, K_ExtensionDescriptor, sdm_pop_context (d));
		case 'M': return sdm_with (d, K_ModuleDescriptor, sdm_pop_module (d));
		case 'Y': {
			SdmNode *disc = sdm_pop_kind (d, K_Identifier);
			SdmNode *ctx = sdm_pop_context (d);
			SdmNode *res = sdm_with (d, K_AnonymousDescriptor, ctx);
			sdm_add_opt (res, disc);
			return res;
		}
		case 'X': return sdm_with (d, K_AnonymousDescriptor, sdm_pop_context (d));
		}
		return NULL;
	case 'f': kind = K_FullTypeMetadata; break;
	case 'F': return sdm_with (d, K_ReflectionMetadataFieldDescriptor, sdm_pop_kind (d, K_Type));
	case 'g': return sdm_with (d, K_OpaqueTypeDescriptorAccessor, sdm_pop (d));
	case 'h': return sdm_with (d, K_OpaqueTypeDescriptorAccessorImpl, sdm_pop (d));
	case 'i': kind = K_TypeMetadataInstantiationFunction; break;
	case 'I': kind = K_TypeMetadataInstantiationCache; break;
	case 'j': return sdm_with (d, K_OpaqueTypeDescriptorAccessorKey, sdm_pop (d));
	case 'J': return sdm_with (d, K_NoncanonicalSpecializedGenericTypeMetadataCache, sdm_pop (d));
	case 'k': return sdm_with (d, K_OpaqueTypeDescriptorAccessorVar, sdm_pop (d));
	case 'K': return sdm_with (d, K_MetadataInstantiationCache, sdm_pop (d));
	case 'l': kind = K_TypeMetadataSingletonInitializationCache; break;
	case 'L': kind = K_TypeMetadataLazyCache; break;
	case 'm': kind = K_Metaclass; break;
	case 'M': kind = K_CanonicalSpecializedGenericMetaclass; break;
	case 'n': kind = K_NominalTypeDescriptor; break;
	case 'N': kind = K_NoncanonicalSpecializedGenericTypeMetadata; break;
	case 'o': kind = K_ClassMetadataBaseOffset; break;
	case 'p': return sdm_with (d, K_ProtocolDescriptor, sdm_pop_protocol (d));
	case 'P': kind = K_GenericTypeMetadataPattern; break;
	case 'Q': return sdm_with (d, K_OpaqueTypeDescriptor, sdm_pop (d));
	case 'r': kind = K_TypeMetadataCompletionFunction; break;
	case 's': kind = K_ObjCResilientClassStub; break;
	case 'S': return sdm_with (d, K_ProtocolSelfConformanceDescriptor, sdm_pop_protocol (d));
	case 't': kind = K_FullObjCResilientClassStub; break;
	case 'u': kind = K_MethodLookupFunction; break;
	case 'U': kind = K_ObjCMetadataUpdateFunction; break;
	case 'V': return sdm_with (d, K_PropertyDescriptor, sdm_pop_if (d, is_entity));
	default: return NULL;
	}
	return sdm_with (d, kind, sdm_pop_kind (d, K_Type));
}

static SdmNode *sdm_witness(Sdm *d) {
	switch (sdm_next (d)) {
	case 'C': return sdm_with (d, K_EnumCase, sdm_pop_if (d, is_entity));
	case 'V': return sdm_with (d, K_ValueWitnessTable, sdm_pop_kind (d, K_Type));
	case 'v': {
		const char *dir = NULL;
		switch (sdm_next (d)) {
		case 'd': dir = "direct"; break;
		case 'i': dir = "indirect"; break;
		default: return NULL;
		}
		return sdm_with2 (d, K_FieldOffset, sdm_text (d, K_Directness, dir, -1), sdm_pop_if (d, is_entity));
	}
	case 'S': return sdm_with (d, K_ProtocolSelfConformanceWitnessTable, sdm_pop_protocol (d));
	case 'P': return sdm_with (d, K_ProtocolWitnessTable, sdm_pop_protocol_conformance (d));
	case 'p': return sdm_with (d, K_ProtocolWitnessTablePattern, sdm_pop_protocol_conformance (d));
	case 'G': return sdm_with (d, K_GenericProtocolWitnessTable, sdm_pop_protocol_conformance (d));
	case 'I': return sdm_with (d, K_GenericProtocolWitnessTableInstantiationFunction, sdm_pop_protocol_conformance (d));
	case 'r': return sdm_with (d, K_ResilientProtocolWitnessTable, sdm_pop_protocol_conformance (d));
	case 'l':
	case 'L': {
		const bool acc = d->s[d->pos - 1] == 'l';
		SdmNode *conf = sdm_pop_protocol_conformance (d);
		SdmNode *type = sdm_pop_kind (d, K_Type);
		return sdm_with2 (d, acc? K_LazyProtocolWitnessTableAccessor: K_LazyProtocolWitnessTableCacheVariable, type, conf);
	}
	case 'a': return sdm_with (d, K_ProtocolWitnessTableAccessor, sdm_pop_protocol_conformance (d));
	case 'T': {
		SdmNode *protoTy = sdm_pop_kind (d, K_Type);
		SdmNode *path = sdm_new (d, K_AssocTypePath);
		bool first = false;
		do {
			first = sdm_pop_kind (d, K_FirstElementMarker) != NULL;
			SdmNode *at = sdm_pop_assoc_type_name (d);
			if (!at || !path) {
				return NULL;
			}
			sdm_add (path, at);
		} while (!first);
		sdm_reverse (path, 0);
		SdmNode *conf = sdm_pop_protocol_conformance (d);
		return sdm_with3 (d, K_AssociatedTypeWitnessTableAccessor, conf, path, protoTy);
	}
	case 'Z':
	case 'z': {
		const bool fn = d->s[d->pos - 1] == 'Z';
		SdmNode *list = sdm_new (d, K_GlobalVariableOnceDeclList);
		while (list && sdm_pop_kind (d, K_FirstElementMarker)) {
			SdmNode *id = sdm_pop_if (d, is_decl_name);
			if (!id) {
				return NULL;
			}
			sdm_add (list, id);
		}
		if (!list) {
			return NULL;
		}
		sdm_reverse (list, 0);
		SdmNode *ctx = sdm_pop_context (d);
		return sdm_with2 (d, fn? K_GlobalVariableOnceFunction: K_GlobalVariableOnceToken, ctx, list);
	}
	case 't': {
		SdmNode *name = sdm_pop_if (d, is_decl_name);
		SdmNode *conf = sdm_pop_protocol_conformance (d);
		return sdm_with2 (d, K_AssociatedTypeMetadataAccessor, conf, name);
	}
	case 'b': {
		SdmNode *proto = sdm_pop_protocol (d);
		SdmNode *conf = sdm_pop_protocol_conformance (d);
		return sdm_with2 (d, K_BaseWitnessTableAccessor, conf, proto);
	}
	case 'O': {
		int kind = 0;
		switch (sdm_next (d)) {
		case 'y': kind = K_OutlinedCopy; break;
		case 'e': kind = K_OutlinedConsume; break;
		case 'r': kind = K_OutlinedRetain; break;
		case 's': kind = K_OutlinedRelease; break;
		case 'b': kind = K_OutlinedInitializeWithTake; break;
		case 'c': kind = K_OutlinedInitializeWithCopy; break;
		case 'd': kind = K_OutlinedAssignWithTake; break;
		case 'f': kind = K_OutlinedAssignWithCopy; break;
		case 'h': kind = K_OutlinedDestroy; break;
		case 'B': kind = K_OutlinedInitializeWithTakeNoValueWitness; break;
		case 'C': kind = K_OutlinedInitializeWithCopyNoValueWitness; break;
		case 'D': kind = K_OutlinedAssignWithTakeNoValueWitness; break;
		case 'F': kind = K_OutlinedAssignWithCopyNoValueWitness; break;
		case 'H': kind = K_OutlinedDestroyNoValueWitness; break;
		case 'i': kind = K_OutlinedEnumTagStore; break;
		case 'j': kind = K_OutlinedEnumProjectDataForLoad; break;
		case 'g': kind = K_OutlinedEnumGetTag; break;
		default: return NULL;
		}
		if (kind == K_OutlinedEnumTagStore || kind == K_OutlinedEnumProjectDataForLoad || kind == K_OutlinedEnumGetTag) {
			if (sdm_index (d) < 0) {
				return NULL;
			}
		}
		SdmNode *sig = sdm_pop_kind (d, K_DependentGenericSignature);
		SdmNode *res = sdm_with (d, kind, sdm_pop_kind (d, K_Type));
		sdm_add_opt (res, sig);
		return res;
	}
	}
	return NULL;
}

static const char *sdm_value_witnesses[][2] = {
	{ "al", "allocateBuffer" }, { "ca", "assignWithCopy" }, { "ta", "assignWithTake" },
	{ "de", "deallocateBuffer" }, { "xx", "destroy" }, { "XX", "destroyBuffer" },
	{ "Xx", "destroyArray" }, { "CP", "initializeBufferWithCopyOfBuffer" },
	{ "Cp", "initializeBufferWithCopy" }, { "cp", "initializeWithCopy" },
	{ "Tk", "initializeBufferWithTake" }, { "tk", "initializeWithTake" }, { "pr", "projectBuffer" },
	{ "TK", "initializeBufferWithTakeOfBuffer" }, { "Cc", "initializeArrayWithCopy" },
	{ "Tt", "initializeArrayWithTakeFrontToBack" }, { "tT", "initializeArrayWithTakeBackToFront" },
	{ "xs", "storeExtraInhabitant" }, { "xg", "getExtraInhabitantIndex" }, { "ug", "getEnumTag" },
	{ "up", "destructiveProjectEnumData" }, { "ui", "destructiveInjectEnumTag" },
	{ "et", "getEnumTagSinglePayload" }, { "st", "storeEnumTagSinglePayload" },
	{ NULL, NULL }
};

static SdmNode *sdm_value_witness(Sdm *d) {
	char code[3] = { sdm_next (d), sdm_next (d), 0 };
	int i;
	for (i = 0; sdm_value_witnesses[i][0]; i++) {
		if (!strcmp (code, sdm_value_witnesses[i][0])) {
			SdmNode *vw = sdm_text (d, K_ValueWitness, sdm_value_witnesses[i][1], -1);
			return sdm_add (vw, sdm_pop_kind (d, K_Type));
		}
	}
	return NULL;
}

static SdmNode *sdm_builtin_type(Sdm *d) {
	const char *name = NULL;
	char tmp[64];
	switch (sdm_next (d)) {
	case 'b': name = "Builtin.BridgeObject"; break;
	case 'B': name = "Builtin.UnsafeValueBuffer"; break;
	case 'e': name = "Builtin.Executor"; break;
	case 'd': name = "Builtin.NonDefaultDistributedActorStorage"; break;
	case 'c': name = "Builtin.RawUnsafeContinuation"; break;
	case 'D': name = "Builtin.DefaultActorStorage"; break;
	case 'j': name = "Builtin.Job"; break;
	case 'I': name = "Builtin.IntLiteral"; break;
	case 'O': name = "Builtin.UnknownObject"; break;
	case 'o': name = "Builtin.NativeObject"; break;
	case 'p': name = "Builtin.RawPointer"; break;
	case 't': name = "Builtin.SILToken"; break;
	case 'w': name = "Builtin.Word"; break;
	case 'P': name = "Builtin.PackIndex"; break;
	case 'A': name = "Builtin.ImplicitActor"; break;
	case 'f':
	case 'i': {
		const bool isfloat = d->s[d->pos - 1] == 'f';
		int size = sdm_index (d) - 1;
		if (size <= 0 || size > 4096) {
			return NULL;
		}
		snprintf (tmp, sizeof (tmp), isfloat? "Builtin.FPIEEE%d": "Builtin.Int%d", size);
		name = tmp;
		break;
	}
	default:
		return NULL;
	}
	return sdm_type (d, sdm_text (d, K_BuiltinTypeName, name, -1));
}

static SdmNode *sdm_special_type(Sdm *d) {
	switch (sdm_next (d)) {
	case 'E': return sdm_pop_function_type (d, K_NoEscapeFunctionType);
	case 'A': return sdm_pop_function_type (d, K_EscapingAutoClosureType);
	case 'f': return sdm_pop_function_type (d, K_ThinFunctionType);
	case 'K': return sdm_pop_function_type (d, K_AutoClosureType);
	case 'U': return sdm_pop_function_type (d, K_UncurriedFunctionType);
	case 'B': return sdm_pop_function_type (d, K_ObjCBlock);
	case 'C': return sdm_pop_function_type (d, K_CFunctionPointer);
	case 'o': return sdm_type (d, sdm_with (d, K_Unowned, sdm_pop_kind (d, K_Type)));
	case 'u': return sdm_type (d, sdm_with (d, K_Unmanaged, sdm_pop_kind (d, K_Type)));
	case 'w': return sdm_type (d, sdm_with (d, K_Weak, sdm_pop_kind (d, K_Type)));
	case 'D': return sdm_type (d, sdm_with (d, K_DynamicSelf, sdm_pop_kind (d, K_Type)));
	case 'M':
	case 'm': {
		const bool existential = d->s[d->pos - 1] == 'm';
		const char *repr = NULL;
		switch (sdm_next (d)) {
		case 't': repr = "@thin"; break;
		case 'T': repr = "@thick"; break;
		case 'o': repr = "@objc_metatype"; break;
		default: return NULL;
		}
		SdmNode *mtr = sdm_text (d, K_MetatypeRepresentation, repr, -1);
		SdmNode *type = sdm_pop_kind (d, K_Type);
		return sdm_type (d, sdm_with2 (d, existential? K_ExistentialMetatype: K_Metatype, mtr, type));
	}
	case 'p': return sdm_type (d, sdm_with (d, K_ExistentialMetatype, sdm_pop_kind (d, K_Type)));
	case 'c': {
		SdmNode *sc = sdm_pop_kind (d, K_Type);
		SdmNode *protos = sdm_protocol_list (d);
		return sdm_type (d, sdm_with2 (d, K_ProtocolListWithClass, protos, sc));
	}
	case 'l': return sdm_type (d, sdm_with (d, K_ProtocolListWithAnyObject, sdm_protocol_list (d)));
	case 'e': return sdm_type (d, sdm_new (d, K_ErrorType));
	}
	return NULL;
}

static SdmNode *sdm_type_annotation(Sdm *d) {
	switch (sdm_next (d)) {
	case 'a': return sdm_new (d, K_AsyncAnnotation);
	case 'A': return sdm_new (d, K_IsolatedAnyFunctionType);
	case 'b': return sdm_new (d, K_ConcurrentFunctionType);
	case 'c': return sdm_with (d, K_GlobalActorFunctionType, sdm_pop_type_and_get_child (d));
	case 'i': return sdm_type (d, sdm_with (d, K_Isolated, sdm_pop_type_and_get_child (d)));
	case 'k': return sdm_type (d, sdm_with (d, K_NoDerivative, sdm_pop_type_and_get_child (d)));
	case 'K': return sdm_with (d, K_TypedThrowsAnnotation, sdm_pop_type_and_get_child (d));
	case 't': return sdm_type (d, sdm_with (d, K_CompileTimeLiteral, sdm_pop_type_and_get_child (d)));
	case 'T': return sdm_new (d, K_SendingResultFunctionType);
	case 'C': return sdm_new (d, K_NonIsolatedCallerFunctionType);
	case 'u': return sdm_type (d, sdm_with (d, K_Sending, sdm_pop_type_and_get_child (d)));
	case 'l': return sdm_type (d, sdm_with (d, K_ConstValue, sdm_pop_type_and_get_child (d)));
	}
	return NULL;
}

static SdmNode *sdm_operator_identifier(Sdm *d) {
	static const char op_char_table[] = "& @/= >    <*!|+?%-~   ^ .";
	SdmNode *id = sdm_pop_kind (d, K_Identifier);
	if (!id) {
		return NULL;
	}
	char *op = strdup (id->text);
	char *p;
	for (p = op; *p; p++) {
		ut8 c = (ut8)*p;
		if (c >= 0x80) {
			continue;
		}
		if (!islower (c) || op_char_table[c - 'a'] == ' ') {
			free (op);
			return NULL;
		}
		*p = op_char_table[c - 'a'];
	}
	int kind = 0;
	switch (sdm_next (d)) {
	case 'i': kind = K_InfixOperator; break;
	case 'p': kind = K_PrefixOperator; break;
	case 'P': kind = K_PostfixOperator; break;
	default:
		free (op);
		return NULL;
	}
	SdmNode *n = sdm_text (d, kind, op, -1);
	free (op);
	return n;
}

static SdmNode *sdm_symbolic_placeholder(Sdm *d) {
	// \x01 stands for the bytes of a symbolic reference, resolved in order
	if (d->symref_next >= d->nsymrefs) {
		return NULL;
	}
	SdmNode *n = d->symrefs[d->symref_next++];
	sdm_addsub (d, n);
	return n;
}

static SdmNode *sdm_operator(Sdm *d) {
	if (++d->depth > SDM_MAX_DEPTH) {
		return NULL;
	}
	SdmNode *res = NULL;
	char c = sdm_next (d);
	switch (c) {
	case 'A': res = sdm_multi_substitutions (d); break;
	case 'B': res = sdm_builtin_type (d); break;
	case 'C': res = sdm_any_generic_type (d, K_Class); break;
	case 'D': res = sdm_with (d, K_TypeMangling, sdm_pop_kind (d, K_Type)); break;
	case 'E': res = sdm_extension (d); break;
	case 'F': res = sdm_plain_function (d); break;
	case 'G': res = sdm_bound_generic_type (d); break;
	case 'H': res = sdm_operator_H (d); break;
	case 'I': res = sdm_impl_function_type (d); break;
	case 'K': res = sdm_new (d, K_ThrowsAnnotation); break;
	case 'L': res = sdm_local_identifier (d); break;
	case 'M': res = sdm_metatype (d); break;
	case 'N': res = sdm_with (d, K_TypeMetadata, sdm_pop_kind (d, K_Type)); break;
	case 'O': res = sdm_any_generic_type (d, K_Enum); break;
	case 'P': res = sdm_any_generic_type (d, K_Protocol); break;
	case 'Q': res = sdm_archetype (d); break;
	case 'R': res = sdm_generic_requirement (d); break;
	case 'S': res = sdm_standard_substitution (d); break;
	case 'T': res = sdm_thunk_or_specialization (d); break;
	case 'V': res = sdm_any_generic_type (d, K_Structure); break;
	case 'W': res = sdm_witness (d); break;
	case 'X': res = sdm_special_type (d); break;
	case 'Y': res = sdm_type_annotation (d); break;
	case 'Z': res = sdm_with (d, K_Static, sdm_pop_if (d, is_entity)); break;
	case 'a': res = sdm_any_generic_type (d, K_TypeAlias); break;
	case 'c': res = sdm_pop_function_type (d, K_FunctionType); break;
	case 'd': res = sdm_new (d, K_VariadicMarker); break;
	case 'f': res = sdm_function_entity (d); break;
	case 'g': {
		SdmNode *index = sdm_index_node (d);
		SdmNode *conf = sdm_pop_if (d, is_any_conformance);
		res = sdm_with2 (d, K_RetroactiveConformance, index, conf);
		break;
	}
	case 'h': res = sdm_type (d, sdm_with (d, K_Shared, sdm_pop_type_and_get_child (d))); break;
	case 'i': res = sdm_subscript (d); break;
	case 'l': res = sdm_generic_signature (d, false); break;
	case 'm': res = sdm_type (d, sdm_with (d, K_Metatype, sdm_pop_kind (d, K_Type))); break;
	case 'n': res = sdm_type (d, sdm_with (d, K_Owned, sdm_pop_type_and_get_child (d))); break;
	case 'o': res = sdm_operator_identifier (d); break;
	case 'p': res = sdm_type (d, sdm_protocol_list (d)); break;
	case 'q': res = sdm_type (d, sdm_generic_param_index (d)); break;
	case 'r': res = sdm_generic_signature (d, true); break;
	case 's': res = sdm_text (d, K_Module, "Swift", -1); break;
	case 't': res = sdm_pop_tuple (d); break;
	case 'u': {
		SdmNode *sig = sdm_pop_kind (d, K_DependentGenericSignature);
		SdmNode *ty = sdm_pop_kind (d, K_Type);
		res = sdm_type (d, sdm_with2 (d, K_DependentGenericType, sig, ty));
		break;
	}
	case 'v': res = sdm_accessor (d, sdm_entity (d, K_Variable)); break;
	case 'w': res = sdm_value_witness (d); break;
	case 'x': res = sdm_type (d, sdm_generic_param (d, 0, 0)); break;
	case 'y': res = sdm_new (d, K_EmptyList); break;
	case 'z': res = sdm_type (d, sdm_with (d, K_InOut, sdm_pop_type_and_get_child (d))); break;
	case '_':
		res = sdm_new (d, K_FirstElementMarker);
		break;
	case 1:
		res = sdm_symbolic_placeholder (d);
		break;
	case '.':
		d->pos--;
		res = sdm_text (d, K_Suffix, d->s + d->pos, d->len - d->pos);
		d->pos = d->len;
		break;
	default:
		d->pos--;
		res = sdm_identifier (d);
		break;
	}
	d->depth--;
	return res;
}

static bool sdm_parse(Sdm *d) {
	while (d->pos < d->len) {
		SdmNode *n = sdm_operator (d);
		if (!n) {
			return false;
		}
		sdm_push (d, n);
	}
	return true;
}

static SdmNode *sdm_global(Sdm *d) {
	if (!sdm_parse (d)) {
		return NULL;
	}
	SdmNode *top = sdm_new (d, K_Global);
	SdmNode *parent = top;
	SdmNode *suffix = sdm_pop_kind (d, K_Suffix);
	SdmNode *attr;
	while ((attr = sdm_pop_if (d, is_func_attr))) {
		sdm_add (parent, attr);
		if (attr->kind == K_PartialApplyForwarder || attr->kind == K_PartialApplyObjCForwarder) {
			parent = attr;
		}
	}
	int i;
	for (i = 0; i < d->nstack; i++) {
		SdmNode *n = d->stack[i];
		sdm_add (parent, n->kind == K_Type? sdm_kid (n, 0): n);
	}
	sdm_add_opt (top, suffix);
	return top->nkids? top: NULL;
}

// -- printer --

typedef struct {
	RStrBuf *sb;
	int depth;
	bool invalid;
	bool nosugar;
} SdmPrinter;

static char *swift_demangle_nodes_sugar(const char *s, bool sugar);

static SdmNode *sdm_print(SdmPrinter *p, SdmNode *n, bool as_prefix);

static void sp_s(SdmPrinter *p, const char *s) {
	r_strbuf_append (p->sb, s);
}

static void sp_children(SdmPrinter *p, SdmNode *n, const char *sep) {
	int i;
	for (i = 0; n && i < n->nkids; i++) {
		if (i && sep) {
			sp_s (p, sep);
		}
		sdm_print (p, n->kids[i], false);
	}
}

static char *sdm_param_name(ut64 depth, ut64 index) {
	RStrBuf *sb = r_strbuf_new ("");
	char tmp[32];
	int n = 0;
	do {
		tmp[n++] = 'A' + (index % 26);
		index /= 26;
	} while (index && n < 30);
	while (n > 0) {
		r_strbuf_append_n (sb, &tmp[--n], 1);
	}
	if (depth) {
		r_strbuf_appendf (sb, "%" PFMT64u, depth);
	}
	return r_strbuf_drain (sb);
}

static bool is_swift_module(SdmNode *n) {
	return n && n->kind == K_Module && n->text && !strcmp (n->text, "Swift");
}

static bool is_ident(SdmNode *n, const char *name) {
	return n && n->kind == K_Identifier && n->text && !strcmp (n->text, name);
}

static bool sdm_is_simple_type(SdmNode *n) {
	switch (n->kind) {
	case K_Type:
		return n->nkids > 0 && sdm_is_simple_type (n->kids[0]);
	case K_FunctionType:
	case K_NoEscapeFunctionType:
	case K_AutoClosureType:
	case K_EscapingAutoClosureType:
	case K_ThinFunctionType:
	case K_CFunctionPointer:
	case K_ObjCBlock:
	case K_UncurriedFunctionType:
	case K_ImplFunctionType:
	case K_DependentGenericType:
	case K_OpaqueType:
	case K_ProtocolListWithClass:
	case K_InOut:
	case K_Shared:
	case K_Owned:
	case K_Weak:
	case K_Unowned:
	case K_Unmanaged:
		return false;
	case K_ProtocolList:
		return sdm_kid (n, 0) && sdm_kid (n, 0)->nkids <= 1;
	}
	return true;
}

static void sdm_print_bound_generic(SdmPrinter *p, SdmNode *n) {
	if (n->nkids < 2) {
		return;
	}
	SdmNode *args = n->kids[1];
	if (n->nkids == 2 && n->kind != K_BoundGenericClass && !p->nosugar) {
		SdmNode *unbound = sdm_kid (n->kids[0], 0);
		if (n->kind == K_BoundGenericProtocol) {
			sp_children (p, args, NULL);
			sp_s (p, " as ");
			sdm_print (p, n->kids[0], false);
			return;
		}
		if (unbound && is_swift_module (sdm_kid (unbound, 0))) {
			SdmNode *name = sdm_kid (unbound, 1);
			if (n->kind == K_BoundGenericEnum && args->nkids == 1 && is_ident (name, "Optional")) {
				SdmNode *type = args->kids[0];
				bool parens = !sdm_is_simple_type (type);
				if (parens) {
					sp_s (p, "(");
				}
				sdm_print (p, type, false);
				sp_s (p, parens? ")?": "?");
				return;
			}
			if (n->kind == K_BoundGenericStructure && args->nkids == 1 && is_ident (name, "Array")) {
				sp_s (p, "[");
				sdm_print (p, args->kids[0], false);
				sp_s (p, "]");
				return;
			}
			if (n->kind == K_BoundGenericStructure && args->nkids == 2 && is_ident (name, "Dictionary")) {
				sp_s (p, "[");
				sdm_print (p, args->kids[0], false);
				sp_s (p, " : ");
				sdm_print (p, args->kids[1], false);
				sp_s (p, "]");
				return;
			}
		}
	}
	sdm_print (p, n->kids[0], false);
	sp_s (p, "<");
	sp_children (p, args, ", ");
	sp_s (p, ">");
}

static bool sdm_need_space_before_type(SdmNode *n) {
	switch (n->kind) {
	case K_Type:
		return n->nkids > 0 && sdm_need_space_before_type (n->kids[0]);
	case K_FunctionType:
	case K_NoEscapeFunctionType:
	case K_UncurriedFunctionType:
	case K_DependentGenericType:
		return false;
	}
	return true;
}

static void sdm_print_tuple_element(SdmPrinter *p, SdmNode *elem, SdmNode *label) {
	SdmNode *name = sdm_kid_of (elem, K_TupleElementName);
	SdmNode *type = sdm_kid_of (elem, K_Type);
	if (label) {
		if (label->kind == K_Identifier) {
			sp_s (p, label->text);
			sp_s (p, ": ");
		} else if (label->kind == K_FirstElementMarker) {
			sp_s (p, "_: ");
		}
	} else if (name) {
		sp_s (p, name->text);
		sp_s (p, ": ");
	}
	sdm_print (p, type, false);
	if (sdm_kid_of (elem, K_VariadicMarker)) {
		sp_s (p, "...");
	}
}

static void sdm_print_function_params(SdmPrinter *p, SdmNode *labels, SdmNode *argtuple) {
	SdmNode *params = sdm_kid (argtuple, 0);
	while (params && params->kind == K_Type) {
		params = sdm_kid (params, 0);
	}
	if (!params) {
		p->invalid = true;
		return;
	}
	if (params->kind != K_Tuple) {
		sp_s (p, "(");
		SdmNode *label = labels && labels->nkids? labels->kids[0]: NULL;
		if (label && label->kind == K_Identifier) {
			sp_s (p, label->text);
			sp_s (p, ": ");
		} else if (label && label->kind == K_FirstElementMarker) {
			sp_s (p, "_: ");
		}
		sdm_print (p, params, false);
		sp_s (p, ")");
		return;
	}
	sp_s (p, "(");
	int i;
	for (i = 0; i < params->nkids; i++) {
		if (i) {
			sp_s (p, ", ");
		}
		SdmNode *label = (labels && i < labels->nkids)? labels->kids[i]: NULL;
		sdm_print_tuple_element (p, params->kids[i], label);
	}
	sp_s (p, ")");
}

static void sdm_print_function_type(SdmPrinter *p, SdmNode *labels, SdmNode *n) {
	if (n->nkids < 2) {
		p->invalid = true;
		return;
	}
	switch (n->kind) {
	case K_AutoClosureType:
	case K_EscapingAutoClosureType:
		sp_s (p, "@autoclosure ");
		break;
	case K_ThinFunctionType:
		sp_s (p, "@convention(thin) ");
		break;
	case K_CFunctionPointer:
		sp_s (p, "@convention(c) ");
		break;
	case K_ObjCBlock:
		sp_s (p, "@convention(block) ");
		break;
	}
	bool isasync = false;
	bool sendable = false;
	bool sending = false;
	SdmNode *throws = NULL;
	int i;
	for (i = 0; i < n->nkids - 2; i++) {
		SdmNode *k = n->kids[i];
		switch (k->kind) {
		case K_SendingResultFunctionType:
			sending = true;
			break;
		case K_NonIsolatedCallerFunctionType:
			sp_s (p, "nonisolated(nonsending) ");
			break;
		case K_IsolatedAnyFunctionType:
			sp_s (p, "@isolated(any) ");
			break;
		case K_GlobalActorFunctionType:
			sp_s (p, "@");
			sdm_print (p, sdm_kid (k, 0), false);
			sp_s (p, " ");
			break;
		case K_ThrowsAnnotation:
		case K_TypedThrowsAnnotation:
			throws = k;
			break;
		case K_ConcurrentFunctionType:
			sendable = true;
			break;
		case K_AsyncAnnotation:
			isasync = true;
			break;
		}
	}
	if (sendable) {
		sp_s (p, "@Sendable ");
	}
	sdm_print_function_params (p, labels, n->kids[n->nkids - 2]);
	if (isasync) {
		sp_s (p, " async");
	}
	if (throws) {
		sp_s (p, " throws");
		if (throws->kind == K_TypedThrowsAnnotation) {
			sp_s (p, "(");
			sdm_print (p, sdm_kid (throws, 0), false);
			sp_s (p, ")");
		}
	}
	sp_s (p, " -> ");
	if (sending) {
		sp_s (p, "sending ");
	}
	sp_children (p, n->kids[n->nkids - 1], NULL);
}

static void sdm_print_entity_type(SdmPrinter *p, SdmNode *entity, SdmNode *type) {
	SdmNode *labels = sdm_kid_of (entity, K_LabelList);
	if (labels) {
		if (type->kind == K_DependentGenericType) {
			sdm_print (p, sdm_kid (type, 0), false);
			SdmNode *dep = sdm_kid (type, 1);
			if (dep && sdm_need_space_before_type (dep)) {
				sp_s (p, " ");
			}
			type = sdm_kid (dep, 0);
		}
		if (!type) {
			p->invalid = true;
			return;
		}
		switch (type->kind) {
		case K_FunctionType:
		case K_NoEscapeFunctionType:
		case K_UncurriedFunctionType:
		case K_CFunctionPointer:
		case K_ThinFunctionType:
			sdm_print_function_type (p, labels, type);
			return;
		}
	}
	sdm_print (p, type, false);
}

enum { TP_NONE, TP_COLON, TP_FUNC };

static bool sdm_should_print_context(SdmNode *ctx) {
	return ctx != NULL;
}

static SdmNode *sdm_print_entity(SdmPrinter *p, SdmNode *e, bool as_prefix, int tp, bool hasname,
		const char *extra, st64 extra_index, const char *overwrite) {
	bool multiword = extra && strchr (extra, ' ');
	bool localname = hasname && sdm_kid (e, 1) && sdm_kid (e, 1)->kind == K_LocalDeclName;
	if (localname) {
		multiword = true;
	}
	if (as_prefix && (tp != TP_NONE || multiword)) {
		return e;
	}
	SdmNode *postfix = NULL;
	SdmNode *ctx = sdm_kid (e, 0);
	if (sdm_should_print_context (ctx)) {
		if (multiword) {
			postfix = ctx;
		} else {
			int cur = r_strbuf_length (p->sb);
			postfix = sdm_print (p, ctx, true);
			if (r_strbuf_length (p->sb) != cur) {
				sp_s (p, ".");
			}
		}
	}
	if (hasname || overwrite) {
		if (extra && multiword) {
			sp_s (p, extra);
			if (extra_index >= 0) {
				r_strbuf_appendf (p->sb, "%" PFMT64d, extra_index);
			}
			sp_s (p, " of ");
			extra = NULL;
			extra_index = -1;
		}
		int cur = r_strbuf_length (p->sb);
		if (overwrite) {
			sp_s (p, overwrite);
		} else {
			SdmNode *name = sdm_kid (e, 1);
			if (name && name->kind != K_PrivateDeclName) {
				sdm_print (p, name, false);
			}
			SdmNode *pname = sdm_kid_of (e, K_PrivateDeclName);
			if (pname) {
				sdm_print (p, pname, false);
			}
		}
		if (r_strbuf_length (p->sb) != cur && extra) {
			sp_s (p, ".");
		}
	}
	if (extra) {
		sp_s (p, extra);
		if (extra_index >= 0) {
			r_strbuf_appendf (p->sb, "%" PFMT64d, extra_index);
		}
	}
	if (tp != TP_NONE) {
		SdmNode *type = sdm_kid (sdm_kid_of (e, K_Type), 0);
		if (!type) {
			p->invalid = true;
			return NULL;
		}
		if (tp == TP_FUNC) {
			SdmNode *t = type;
			while (t && t->kind == K_DependentGenericType) {
				t = sdm_kid (sdm_kid (t, 1), 0);
			}
			if (!t || (t->kind != K_FunctionType && t->kind != K_NoEscapeFunctionType
					&& t->kind != K_UncurriedFunctionType && t->kind != K_CFunctionPointer
					&& t->kind != K_ThinFunctionType)) {
				tp = TP_COLON;
			}
		}
		if (tp == TP_COLON) {
			sp_s (p, " : ");
			sdm_print_entity_type (p, e, type);
		} else {
			if (multiword || sdm_need_space_before_type (type)) {
				sp_s (p, " ");
			}
			sdm_print_entity_type (p, e, type);
		}
	}
	if (!as_prefix && postfix) {
		switch (e->kind) {
		case K_DefaultArgumentInitializer:
		case K_Initializer:
		case K_PropertyWrapperBackingInitializer:
		case K_PropertyWrapperInitFromProjectedValue:
			sp_s (p, " of ");
			break;
		default:
			sp_s (p, " in ");
			break;
		}
		sdm_print (p, postfix, false);
		postfix = NULL;
	}
	return postfix;
}

static SdmNode *sdm_print_abstract_storage(SdmPrinter *p, SdmNode *n, bool as_prefix, const char *extra) {
	if (!n) {
		p->invalid = true;
		return NULL;
	}
	switch (n->kind) {
	case K_Variable:
		return sdm_print_entity (p, n, as_prefix, TP_COLON, true, extra, -1, NULL);
	case K_Subscript:
		return sdm_print_entity (p, n, as_prefix, TP_COLON, false, extra, -1, "subscript");
	}
	p->invalid = true;
	return NULL;
}

static bool sdm_is_class_type(SdmNode *n) {
	return n && n->kind == K_Class;
}

static bool sdm_is_pack_param(SdmNode *sig, ut64 depth, ut64 index) {
	int i;
	for (i = 0; i < sig->nkids; i++) {
		SdmNode *k = sig->kids[i];
		if (k->kind != K_DependentGenericParamPackMarker) {
			continue;
		}
		SdmNode *gp = sdm_kid (sdm_kid (k, 0), 0);
		if (gp && gp->kind == K_DependentGenericParamType && gp->index == depth
				&& strtoull (gp->text, NULL, 10) == index) {
			return true;
		}
	}
	return false;
}

static void sdm_print_generic_signature(SdmPrinter *p, SdmNode *n) {
	sp_s (p, "<");
	int i;
	int depth = 0;
	bool first = true;
	for (i = 0; i < n->nkids && n->kids[i]->kind == K_DependentGenericParamCount; i++, depth++) {
		ut64 count = n->kids[i]->index;
		ut64 j;
		for (j = 0; j < count && j < 1000; j++) {
			if (!first) {
				sp_s (p, ", ");
			}
			first = false;
			if (sdm_is_pack_param (n, depth, j)) {
				sp_s (p, "each ");
			}
			char *name = sdm_param_name (depth, j);
			sp_s (p, name);
			free (name);
		}
	}
	bool where = false;
	int j;
	for (j = i; j < n->nkids; j++) {
		if (n->kids[j]->kind == K_DependentGenericParamPackMarker) {
			continue;
		}
		sp_s (p, where? ", ": " where ");
		where = true;
		sdm_print (p, n->kids[j], false);
	}
	sp_s (p, ">");
}

static const char *sdm_spec_param_kind_name(ut64 v, char *buf, size_t bufsz) {
	switch (v) {
	case FSP_ConstantPropFunction: return "Constant Propagated Function";
	case FSP_ConstantPropGlobal: return "Constant Propagated Global";
	case FSP_ConstantPropInteger: return "Constant Propagated Integer";
	case FSP_ConstantPropFloat: return "Constant Propagated Float";
	case FSP_ConstantPropString: return "Constant Propagated String";
	case FSP_ConstantPropKeyPath: return "Constant Propagated KeyPath";
	case FSP_ClosureProp: return "Closure Propagated";
	case FSP_ClosurePropEscaping: return "Escaping Closure Propagated";
	case FSP_BoxToValue: return "Value Promoted from Box";
	case FSP_BoxToStack: return "Stack Promoted from Box";
	case FSP_InOutToOut: return "InOut Converted to Out";
	}
	*buf = 0;
	const char *sep = "";
	if (v & FSP_ExistentialToGeneric) {
		r_str_ncpy (buf, "Existential To Protocol Constrained Generic", bufsz);
		sep = " and ";
	}
	if (v & FSP_Dead) {
		size_t l = strlen (buf);
		snprintf (buf + l, bufsz - l, "%sDead", sep);
		sep = " and ";
	}
	if (v & FSP_OwnedToGuaranteed) {
		size_t l = strlen (buf);
		snprintf (buf + l, bufsz - l, "%sOwned To Guaranteed", sep);
		sep = " and ";
	}
	if (v & FSP_GuaranteedToOwned) {
		size_t l = strlen (buf);
		snprintf (buf + l, bufsz - l, "%sGuaranteed To Owned", sep);
		sep = " and ";
	}
	if (v & FSP_SROA) {
		size_t l = strlen (buf);
		snprintf (buf + l, bufsz - l, "%sExploded", sep);
	}
	return buf;
}

static void sdm_print_spec_params(SdmPrinter *p, SdmNode *param) {
	SdmNode *kind = sdm_kid (param, 0);
	if (!kind) {
		return;
	}
	char buf[160];
	ut64 v = kind->index;
	const char *name = sdm_spec_param_kind_name (v, buf, sizeof (buf));
	SdmNode *payload = sdm_kid (param, 1);
	switch (v) {
	case FSP_ClosurePropEscaping:
	case FSP_ClosureProp: {
		r_strbuf_appendf (p->sb, "[%s : %s, Argument Types : [", name, payload && payload->text? payload->text: "");
		int i;
		for (i = 2; i < param->nkids; i++) {
			if (i > 2) {
				sp_s (p, ", ");
			}
			sdm_print (p, param->kids[i], false);
		}
		sp_s (p, "]");
		break;
	}
	case FSP_ConstantPropFunction:
	case FSP_ConstantPropGlobal: {
		const char *text = payload && payload->text? payload->text: "";
		char *dem = swift_demangle_nodes_sugar (text, false);
		r_strbuf_appendf (p->sb, "[%s : %s]", name, dem? dem: text);
		free (dem);
		break;
	}
	case FSP_ConstantPropInteger:
	case FSP_ConstantPropFloat:
	case FSP_ConstantPropString:
	case FSP_ConstantPropKeyPath:
		r_strbuf_appendf (p->sb, "[%s : %s]", name, payload && payload->text? payload->text: "");
		break;
	default:
		sp_s (p, name);
		break;
	}
}

static void sdm_print_spec_prefix(SdmPrinter *p, SdmNode *n, const char *desc) {
	sp_s (p, desc);
	sp_s (p, " <");
	const char *sep = "";
	int argn = 0;
	int i;
	for (i = 0; i < n->nkids; i++) {
		SdmNode *k = n->kids[i];
		switch (k->kind) {
		case K_SpecializationPassID:
			break;
		case K_IsSerialized:
			sp_s (p, sep);
			sep = ", ";
			sp_s (p, "serialized");
			break;
		default:
			if (k->nkids) {
				sp_s (p, sep);
				sep = ", ";
				switch (k->kind) {
				case K_FunctionSignatureSpecializationParam:
					r_strbuf_appendf (p->sb, "Arg[%d] = ", argn);
					sdm_print_spec_params (p, k);
					break;
				case K_FunctionSignatureSpecializationReturn:
					sp_s (p, "Return = ");
					sdm_print_spec_params (p, k);
					break;
				default:
					sdm_print (p, k, false);
					break;
				}
			}
			argn++;
			break;
		}
	}
	sp_s (p, "> of ");
}

static void sdm_print_prefixed(SdmPrinter *p, const char *prefix, SdmNode *child) {
	sp_s (p, prefix);
	sdm_print (p, child, false);
}

static SdmNode *sdm_print(SdmPrinter *p, SdmNode *n, bool as_prefix) {
	if (!n || p->invalid) {
		p->invalid = true;
		return NULL;
	}
	if (++p->depth > SDM_MAX_DEPTH) {
		p->invalid = true;
		p->depth--;
		return NULL;
	}
	SdmNode *res = NULL;
	SdmNode *k0 = sdm_kid (n, 0);
	SdmNode *k1 = sdm_kid (n, 1);
	switch (n->kind) {
	case K_Global:
		sp_children (p, n, NULL);
		break;
	case K_Suffix:
		r_strbuf_appendf (p->sb, " with unmangled suffix \"%s\"", n->text);
		break;
	case K_Type:
	case K_TypeMangling:
		res = sdm_print (p, k0, as_prefix);
		break;
	case K_Identifier:
	case K_Module:
	case K_BuiltinTypeName:
		sp_s (p, n->text);
		break;
	case K_TypeSymbolicReference:
		sp_s (p, "symbolic reference");
		break;
	case K_InfixOperator:
		sp_s (p, n->text);
		sp_s (p, " infix");
		break;
	case K_PrefixOperator:
		sp_s (p, n->text);
		sp_s (p, " prefix");
		break;
	case K_PostfixOperator:
		sp_s (p, n->text);
		sp_s (p, " postfix");
		break;
	case K_Class:
	case K_Structure:
	case K_Enum:
	case K_Protocol:
	case K_TypeAlias:
	case K_OtherNominalType:
		res = sdm_print_entity (p, n, as_prefix, TP_NONE, true, NULL, -1, NULL);
		break;
	case K_LocalDeclName:
		sdm_print (p, k1, false);
		r_strbuf_appendf (p->sb, " #%" PFMT64u, (k0? k0->index: 0) + 1);
		break;
	case K_PrivateDeclName:
		if (n->nkids > 1) {
			sp_s (p, "(");
			sdm_print (p, k1, false);
			r_strbuf_appendf (p->sb, " in %s)", k0->text);
		} else if (k0) {
			r_strbuf_appendf (p->sb, "(in %s)", k0->text);
		}
		break;
	case K_RelatedEntityDeclName:
		r_strbuf_appendf (p->sb, "related decl '%s' for ", k0? k0->text: "");
		sdm_print (p, k1, false);
		break;
	case K_Extension:
		sp_s (p, "(extension in ");
		sdm_print (p, k0, true);
		sp_s (p, "):");
		sdm_print (p, k1, false);
		if (n->nkids == 3) {
			sdm_print (p, n->kids[2], false);
		}
		break;
	case K_Function:
	case K_BoundGenericFunction:
		if (n->kind == K_BoundGenericFunction) {
			// a generic function bound to concrete args
			res = sdm_print_entity (p, k0, as_prefix, TP_FUNC, true, NULL, -1, NULL);
			break;
		}
		res = sdm_print_entity (p, n, as_prefix, TP_FUNC, true, NULL, -1, NULL);
		break;
	case K_Variable:
		res = sdm_print_entity (p, n, as_prefix, TP_COLON, true, NULL, -1, NULL);
		break;
	case K_Subscript:
		res = sdm_print_entity (p, n, as_prefix, TP_FUNC, false, NULL, -1, "subscript");
		break;
	case K_Static:
		sp_s (p, "static ");
		sdm_print (p, k0, false);
		break;
	case K_Getter: res = sdm_print_abstract_storage (p, k0, as_prefix, "getter"); break;
	case K_Setter: res = sdm_print_abstract_storage (p, k0, as_prefix, "setter"); break;
	case K_ModifyAccessor: res = sdm_print_abstract_storage (p, k0, as_prefix, "modify"); break;
	case K_Modify2Accessor: res = sdm_print_abstract_storage (p, k0, as_prefix, "modify2"); break;
	case K_ReadAccessor: res = sdm_print_abstract_storage (p, k0, as_prefix, "read"); break;
	case K_Read2Accessor: res = sdm_print_abstract_storage (p, k0, as_prefix, "read2"); break;
	case K_WillSet: res = sdm_print_abstract_storage (p, k0, as_prefix, "willset"); break;
	case K_DidSet: res = sdm_print_abstract_storage (p, k0, as_prefix, "didset"); break;
	case K_GlobalGetter: res = sdm_print_abstract_storage (p, k0, as_prefix, "getter"); break;
	case K_MaterializeForSet: res = sdm_print_abstract_storage (p, k0, as_prefix, "materializeForSet"); break;
	case K_InitAccessor: res = sdm_print_abstract_storage (p, k0, as_prefix, "init"); break;
	case K_UnsafeAddressor: res = sdm_print_abstract_storage (p, k0, as_prefix, "unsafeAddressor"); break;
	case K_UnsafeMutableAddressor: res = sdm_print_abstract_storage (p, k0, as_prefix, "unsafeMutableAddressor"); break;
	case K_OwningAddressor: res = sdm_print_abstract_storage (p, k0, as_prefix, "owningAddressor"); break;
	case K_OwningMutableAddressor: res = sdm_print_abstract_storage (p, k0, as_prefix, "owningMutableAddressor"); break;
	case K_Allocator:
		res = sdm_print_entity (p, n, as_prefix, TP_FUNC, false, sdm_is_class_type (k0)? "__allocating_init": "init", -1, NULL);
		break;
	case K_Constructor:
		res = sdm_print_entity (p, n, as_prefix, TP_FUNC, n->nkids > 2, "init", -1, NULL);
		break;
	case K_Destructor:
		res = sdm_print_entity (p, n, as_prefix, TP_NONE, false, "deinit", -1, NULL);
		break;
	case K_Deallocator:
		res = sdm_print_entity (p, n, as_prefix, TP_NONE, false, sdm_is_class_type (k0)? "__deallocating_deinit": "deinit", -1, NULL);
		break;
	case K_IsolatedDeallocator:
		res = sdm_print_entity (p, n, as_prefix, TP_NONE, false, sdm_is_class_type (k0)? "__isolated_deallocating_deinit": "deinit", -1, NULL);
		break;
	case K_IVarInitializer:
		res = sdm_print_entity (p, n, as_prefix, TP_NONE, false, "__ivar_initializer", -1, NULL);
		break;
	case K_IVarDestroyer:
		res = sdm_print_entity (p, n, as_prefix, TP_NONE, false, "__ivar_destroyer", -1, NULL);
		break;
	case K_Initializer:
		res = sdm_print_entity (p, n, as_prefix, TP_NONE, false, "variable initialization expression", -1, NULL);
		break;
	case K_PropertyWrapperBackingInitializer:
		res = sdm_print_entity (p, n, as_prefix, TP_NONE, false, "property wrapper backing initializer", -1, NULL);
		break;
	case K_PropertyWrapperInitFromProjectedValue:
		res = sdm_print_entity (p, n, as_prefix, TP_NONE, false, "property wrapper init from projected value", -1, NULL);
		break;
	case K_DefaultArgumentInitializer:
		res = sdm_print_entity (p, n, as_prefix, TP_NONE, false, "default argument ", k1? (st64)k1->index: 0, NULL);
		break;
	case K_ExplicitClosure:
		res = sdm_print_entity (p, n, as_prefix, TP_FUNC, false, "closure #", (k1? (st64)k1->index: 0) + 1, NULL);
		break;
	case K_ImplicitClosure:
		res = sdm_print_entity (p, n, as_prefix, TP_FUNC, false, "implicit closure #", (k1? (st64)k1->index: 0) + 1, NULL);
		break;
	case K_Number:
	case K_Index:
		r_strbuf_appendf (p->sb, "%" PFMT64u, n->index);
		break;
	case K_BoundGenericClass:
	case K_BoundGenericStructure:
	case K_BoundGenericEnum:
	case K_BoundGenericProtocol:
	case K_BoundGenericTypeAlias:
	case K_BoundGenericOtherNominalType:
	case K_BoundGenericOtherType:
		sdm_print_bound_generic (p, n);
		break;
	case K_TypeList:
		sp_children (p, n, NULL);
		break;
	case K_Tuple: {
		sp_s (p, "(");
		int i;
		for (i = 0; i < n->nkids; i++) {
			if (i) {
				sp_s (p, ", ");
			}
			sdm_print_tuple_element (p, n->kids[i], NULL);
		}
		sp_s (p, ")");
		break;
	}
	case K_TupleElement:
		sdm_print_tuple_element (p, n, NULL);
		break;
	case K_FunctionType:
	case K_NoEscapeFunctionType:
	case K_AutoClosureType:
	case K_EscapingAutoClosureType:
	case K_ThinFunctionType:
	case K_CFunctionPointer:
	case K_ObjCBlock:
	case K_UncurriedFunctionType:
		sdm_print_function_type (p, NULL, n);
		break;
	case K_ArgumentTuple:
		sdm_print_function_params (p, NULL, n);
		break;
	case K_ReturnType:
		sp_s (p, " -> ");
		sp_children (p, n, NULL);
		break;
	case K_Metatype:
		if (n->nkids == 2) {
			sdm_print (p, k0, false);
			sp_s (p, " ");
			k0 = k1;
		}
		sdm_print (p, k0, false);
		sp_s (p, ".Type");
		break;
	case K_ExistentialMetatype:
		if (n->nkids == 2) {
			sdm_print (p, k0, false);
			sp_s (p, " ");
			k0 = k1;
		}
		sdm_print (p, k0, false);
		sp_s (p, ".Type");
		break;
	case K_MetatypeRepresentation:
		sp_s (p, n->text);
		break;
	case K_InOut: sdm_print_prefixed (p, "inout ", k0); break;
	case K_Shared: sdm_print_prefixed (p, "__shared ", k0); break;
	case K_Owned: sdm_print_prefixed (p, "__owned ", k0); break;
	case K_Isolated: sdm_print_prefixed (p, "isolated ", k0); break;
	case K_Sending: sdm_print_prefixed (p, "sending ", k0); break;
	case K_CompileTimeLiteral: sdm_print_prefixed (p, "_const ", k0); break;
	case K_ConstValue: sdm_print_prefixed (p, "@const ", k0); break;
	case K_NoDerivative: sdm_print_prefixed (p, "@noDerivative ", k0); break;
	case K_Weak: sdm_print_prefixed (p, "weak ", k0); break;
	case K_Unowned: sdm_print_prefixed (p, "unowned ", k0); break;
	case K_Unmanaged: sdm_print_prefixed (p, "unowned(unsafe) ", k0); break;
	case K_DynamicSelf:
		sp_s (p, "Self");
		break;
	case K_ErrorType:
		sp_s (p, "<ERROR TYPE>");
		break;
	case K_ProtocolList: {
		SdmNode *tl = k0;
		if (!tl || !tl->nkids) {
			sp_s (p, "Any");
		} else {
			sp_children (p, tl, " & ");
		}
		break;
	}
	case K_ProtocolListWithClass:
		sdm_print (p, k1, false);
		sp_s (p, " & ");
		if (k0 && sdm_kid (k0, 0) && sdm_kid (k0, 0)->nkids) {
			sp_children (p, sdm_kid (k0, 0), " & ");
		}
		break;
	case K_ProtocolListWithAnyObject:
		if (k0 && sdm_kid (k0, 0) && sdm_kid (k0, 0)->nkids) {
			sp_children (p, sdm_kid (k0, 0), " & ");
			sp_s (p, " & ");
		}
		sp_s (p, "Swift.AnyObject");
		break;
	case K_DependentGenericParamType: {
		char *name = sdm_param_name (n->index, strtoull (n->text, NULL, 10));
		sp_s (p, name);
		free (name);
		break;
	}
	case K_DependentMemberType:
		sdm_print (p, k0, false);
		sp_s (p, ".");
		sdm_print (p, k1, false);
		break;
	case K_DependentAssociatedTypeRef:
		if (k0) {
			sdm_print (p, k0, false);
			sp_s (p, ".");
		}
		sp_s (p, n->text);
		break;
	case K_DependentGenericType:
		sdm_print (p, k0, false);
		if (k1 && sdm_need_space_before_type (k1)) {
			sp_s (p, " ");
		}
		sdm_print (p, k1, false);
		break;
	case K_DependentGenericSignature:
		sdm_print_generic_signature (p, n);
		break;
	case K_DependentGenericConformanceRequirement:
		sdm_print (p, k0, false);
		sp_s (p, ": ");
		sdm_print (p, k1, false);
		break;
	case K_DependentGenericSameTypeRequirement:
		sdm_print (p, k0, false);
		sp_s (p, " == ");
		sdm_print (p, k1, false);
		break;
	case K_DependentGenericLayoutRequirement:
		sdm_print (p, k0, false);
		sp_s (p, ": ");
		sp_s (p, k1->text);
		if (n->nkids > 2) {
			sp_s (p, "(");
			sdm_print (p, n->kids[2], false);
			if (n->nkids > 3) {
				sp_s (p, ", ");
				sdm_print (p, n->kids[3], false);
			}
			sp_s (p, ")");
		}
		break;
	case K_DependentGenericParamPackMarker:
		break;
	case K_OpaqueReturnType:
		sp_s (p, "some");
		break;
	case K_OpaqueReturnTypeOf:
		sp_s (p, "<<opaque return type of ");
		sp_children (p, n, NULL);
		sp_s (p, ">>");
		break;
	case K_OpaqueType:
		sdm_print (p, k0, false);
		sp_s (p, ".");
		sdm_print (p, k1, false);
		break;
	case K_OpaqueReturnTypeIndex:
		r_strbuf_appendf (p->sb, "%" PFMT64u, n->index);
		break;
	case K_ProtocolConformance:
		sdm_print (p, k0, false);
		sp_s (p, " : ");
		sdm_print (p, k1, false);
		sp_s (p, " in ");
		sdm_print (p, sdm_kid (n, 2), false);
		break;
	case K_ConcreteProtocolConformance:
		sp_s (p, "concrete protocol conformance ");
		sdm_print (p, k0, false);
		sp_s (p, " to ");
		sdm_print (p, k1, false);
		break;
	case K_ProtocolConformanceRefInTypeModule:
		sp_s (p, "protocol conformance ref (type's module) ");
		sp_children (p, n, NULL);
		break;
	case K_ProtocolConformanceRefInProtocolModule:
		sp_s (p, "protocol conformance ref (protocol's module) ");
		sp_children (p, n, NULL);
		break;
	case K_ProtocolConformanceRefInOtherModule:
		sp_s (p, "protocol conformance ref (retroactive) ");
		sp_children (p, n, NULL);
		break;
	case K_RetroactiveConformance:
		sp_s (p, "retroactive @ ");
		sdm_print (p, k0, false);
		sdm_print (p, k1, false);
		break;
	// function attributes
	case K_PartialApplyForwarder:
	case K_PartialApplyObjCForwarder:
		sp_s (p, n->kind == K_PartialApplyForwarder? "partial apply forwarder": "partial apply ObjC forwarder");
		if (n->nkids) {
			sp_s (p, " for ");
			sp_children (p, n, NULL);
		}
		break;
	case K_ObjCAttribute: sp_s (p, "@objc "); break;
	case K_NonObjCAttribute: sp_s (p, "@nonobjc "); break;
	case K_DynamicAttribute: sp_s (p, "dynamic "); break;
	case K_DirectMethodReferenceAttribute: sp_s (p, "super "); break;
	case K_MergedFunction: sp_s (p, "merged "); break;
	case K_DistributedThunk: sp_s (p, "distributed thunk "); break;
	case K_DistributedAccessor: sp_s (p, "distributed accessor for "); break;
	case K_DynamicallyReplaceableFunctionVar: sp_s (p, "dynamically replaceable variable for "); break;
	case K_DynamicallyReplaceableFunctionKey: sp_s (p, "dynamically replaceable key for "); break;
	case K_DynamicallyReplaceableFunctionImpl: sp_s (p, "dynamically replaceable thunk for "); break;
	case K_AsyncFunctionPointer: sp_s (p, "async function pointer to "); break;
	case K_AccessibleFunctionRecord: sp_s (p, "accessible function runtime record for "); break;
	case K_AsyncAwaitResumePartialFunction:
		sp_s (p, "(");
		sdm_print (p, k0, false);
		sp_s (p, ") await resume partial function for ");
		break;
	case K_AsyncSuspendResumePartialFunction:
		sp_s (p, "(");
		sdm_print (p, k0, false);
		sp_s (p, ") suspend resume partial function for ");
		break;
	case K_OutlinedVariable:
		r_strbuf_appendf (p->sb, "outlined variable #%" PFMT64u " of ", n->index);
		break;
	case K_OutlinedReadOnlyObject:
		r_strbuf_appendf (p->sb, "outlined read-only object #%" PFMT64u " of ", n->index);
		break;
	case K_LabelList:
		break;
	case K_FunctionSignatureSpecialization:
		sdm_print_spec_prefix (p, n, "function signature specialization");
		break;
	case K_GenericSpecialization:
		sdm_print_spec_prefix (p, n, "generic specialization");
		break;
	case K_GenericSpecializationNotReAbstracted:
		sdm_print_spec_prefix (p, n, "generic not re-abstracted specialization");
		break;
	case K_GenericSpecializationInResilienceDomain:
		sdm_print_spec_prefix (p, n, "generic specialization in resilience domain");
		break;
	case K_GenericSpecializationPrespecialized:
		sdm_print_spec_prefix (p, n, "generic pre-specialization");
		break;
	case K_InlinedGenericFunction:
		sdm_print_spec_prefix (p, n, "inlined generic function");
		break;
	case K_GenericPartialSpecialization:
		sdm_print_spec_prefix (p, n, "generic partial specialization");
		break;
	case K_GenericPartialSpecializationNotReAbstracted:
		sdm_print_spec_prefix (p, n, "generic not-reabstracted partial specialization");
		break;
	case K_GenericSpecializationParam:
		sdm_print (p, k0, false);
		break;
	case K_CurryThunk: sdm_print_prefixed (p, "curry thunk of ", k0); break;
	case K_DispatchThunk: sdm_print_prefixed (p, "dispatch thunk of ", k0); break;
	case K_MethodDescriptor: sdm_print_prefixed (p, "method descriptor for ", k0); break;
	case K_ProtocolSelfConformanceWitness: sdm_print_prefixed (p, "protocol self-conformance witness for ", k0); break;
	case K_ProtocolWitness:
		sp_s (p, "protocol witness for ");
		sdm_print (p, k1, false);
		sp_s (p, " in conformance ");
		sdm_print (p, k0, false);
		break;
	case K_VTableThunk:
		sp_s (p, "vtable thunk for ");
		sdm_print (p, k1, false);
		sp_s (p, " dispatching to ");
		sdm_print (p, k0, false);
		break;
	case K_ReabstractionThunk:
	case K_ReabstractionThunkHelper:
	case K_ReabstractionThunkHelperWithSelf: {
		sp_s (p, n->kind == K_ReabstractionThunk? "reabstraction thunk ": "reabstraction thunk helper ");
		int idx = 0;
		if (n->nkids == 3 && k0->kind == K_DependentGenericSignature) {
			sdm_print (p, k0, false);
			sp_s (p, " ");
			idx = 1;
		}
		if (n->kind == K_ReabstractionThunkHelperWithSelf) {
			sp_s (p, "with self ");
			sdm_print (p, sdm_kid (n, idx), false);
			sp_s (p, " ");
			idx++;
		}
		sp_s (p, "from ");
		sdm_print (p, sdm_kid (n, idx), false);
		sp_s (p, " to ");
		sdm_print (p, sdm_kid (n, idx + 1), false);
		break;
	}
	case K_PackExpansion:
		sdm_print_prefixed (p, "repeat ", k0);
		break;
	case K_Pack:
		sp_s (p, "Pack{");
		sp_children (p, n, ", ");
		sp_s (p, "}");
		break;
	case K_BaseConformanceDescriptor:
		sp_s (p, "base conformance descriptor for ");
		sdm_print (p, k0, false);
		sp_s (p, ": ");
		sdm_print (p, k1, false);
		break;
	case K_ReabstractionThunkHelperWithGlobalActor:
		sdm_print (p, k0, false);
		sp_s (p, " with global actor constraint ");
		sdm_print (p, k1, false);
		break;
	case K_CoroutineContinuationPrototype: sdm_print_prefixed (p, "coroutine continuation prototype for ", k0); break;
	case K_AssociatedTypeDescriptor: sdm_print_prefixed (p, "associated type descriptor for ", k0); break;
	case K_ProtocolRequirementsBaseDescriptor: sdm_print_prefixed (p, "protocol requirements base descriptor for ", k0); break;
	case K_DefaultAssociatedTypeMetadataAccessor: sdm_print_prefixed (p, "default associated type metadata accessor for ", k0); break;
	case K_TypeMetadata: sdm_print_prefixed (p, "type metadata for ", k0); break;
	case K_TypeMetadataAccessFunction: sdm_print_prefixed (p, "type metadata accessor for ", k0); break;
	case K_CanonicalSpecializedGenericTypeMetadataAccessFunction: sdm_print_prefixed (p, "canonical specialized generic type metadata accessor for ", k0); break;
	case K_ProtocolConformanceDescriptor: sdm_print_prefixed (p, "protocol conformance descriptor for ", k0); break;
	case K_ReflectionMetadataBuiltinDescriptor: sdm_print_prefixed (p, "reflection metadata builtin descriptor ", k0); break;
	case K_ReflectionMetadataSuperclassDescriptor: sdm_print_prefixed (p, "reflection metadata superclass descriptor ", k0); break;
	case K_TypeMetadataDemanglingCache: sdm_print_prefixed (p, "demangling cache variable for type metadata for ", k0); break;
	case K_FullTypeMetadata: sdm_print_prefixed (p, "full type metadata for ", k0); break;
	case K_ReflectionMetadataFieldDescriptor: sdm_print_prefixed (p, "reflection metadata field descriptor ", k0); break;
	case K_OpaqueTypeDescriptorAccessor: sdm_print_prefixed (p, "opaque type descriptor accessor for ", k0); break;
	case K_OpaqueTypeDescriptorAccessorImpl: sdm_print_prefixed (p, "opaque type descriptor accessor impl for ", k0); break;
	case K_OpaqueTypeDescriptorAccessorKey: sdm_print_prefixed (p, "opaque type descriptor accessor key for ", k0); break;
	case K_OpaqueTypeDescriptorAccessorVar: sdm_print_prefixed (p, "opaque type descriptor accessor var for ", k0); break;
	case K_TypeMetadataInstantiationFunction: sdm_print_prefixed (p, "type metadata instantiation function for ", k0); break;
	case K_TypeMetadataInstantiationCache: sdm_print_prefixed (p, "type metadata instantiation cache for ", k0); break;
	case K_MetadataInstantiationCache: sdm_print_prefixed (p, "metadata instantiation cache for ", k0); break;
	case K_TypeMetadataSingletonInitializationCache: sdm_print_prefixed (p, "type metadata singleton initialization cache for ", k0); break;
	case K_TypeMetadataLazyCache: sdm_print_prefixed (p, "lazy cache variable for type metadata for ", k0); break;
	case K_Metaclass: sdm_print_prefixed (p, "metaclass for ", k0); break;
	case K_CanonicalSpecializedGenericMetaclass: sdm_print_prefixed (p, "specialized generic metaclass for ", k0); break;
	case K_NominalTypeDescriptor: sdm_print_prefixed (p, "nominal type descriptor for ", k0); break;
	case K_NoncanonicalSpecializedGenericTypeMetadata: sdm_print_prefixed (p, "noncanonical specialized generic type metadata for ", k0); break;
	case K_NoncanonicalSpecializedGenericTypeMetadataCache: sdm_print_prefixed (p, "cache variable for noncanonical specialized generic type metadata for ", k0); break;
	case K_ClassMetadataBaseOffset: sdm_print_prefixed (p, "class metadata base offset for ", k0); break;
	case K_ProtocolDescriptor: sdm_print_prefixed (p, "protocol descriptor for ", k0); break;
	case K_GenericTypeMetadataPattern: sdm_print_prefixed (p, "generic type metadata pattern for ", k0); break;
	case K_OpaqueTypeDescriptor: sdm_print_prefixed (p, "opaque type descriptor for ", k0); break;
	case K_TypeMetadataCompletionFunction: sdm_print_prefixed (p, "type metadata completion function for ", k0); break;
	case K_ObjCResilientClassStub: sdm_print_prefixed (p, "ObjC resilient class stub for ", k0); break;
	case K_FullObjCResilientClassStub: sdm_print_prefixed (p, "full ObjC resilient class stub for ", k0); break;
	case K_ProtocolSelfConformanceDescriptor: sdm_print_prefixed (p, "protocol self-conformance descriptor for ", k0); break;
	case K_MethodLookupFunction: sdm_print_prefixed (p, "method lookup function for ", k0); break;
	case K_ObjCMetadataUpdateFunction: sdm_print_prefixed (p, "ObjC metadata update function for ", k0); break;
	case K_PropertyDescriptor: sdm_print_prefixed (p, "property descriptor for ", k0); break;
	case K_EnumCase: sdm_print_prefixed (p, "enum case for ", k0); break;
	case K_ValueWitnessTable: sdm_print_prefixed (p, "value witness table for ", k0); break;
	case K_FieldOffset:
		sdm_print (p, k0, false);
		sdm_print_prefixed (p, "field offset for ", k1);
		break;
	case K_Directness:
		sp_s (p, n->text);
		sp_s (p, " ");
		break;
	case K_ProtocolWitnessTable: sdm_print_prefixed (p, "protocol witness table for ", k0); break;
	case K_ProtocolWitnessTablePattern: sdm_print_prefixed (p, "protocol witness table pattern for ", k0); break;
	case K_GenericProtocolWitnessTable: sdm_print_prefixed (p, "generic protocol witness table for ", k0); break;
	case K_GenericProtocolWitnessTableInstantiationFunction: sdm_print_prefixed (p, "instantiation function for generic protocol witness table for ", k0); break;
	case K_ResilientProtocolWitnessTable: sdm_print_prefixed (p, "resilient protocol witness table for ", k0); break;
	case K_ProtocolSelfConformanceWitnessTable: sdm_print_prefixed (p, "protocol self-conformance witness table for ", k0); break;
	case K_ProtocolWitnessTableAccessor: sdm_print_prefixed (p, "protocol witness table accessor for ", k0); break;
	case K_LazyProtocolWitnessTableAccessor:
	case K_LazyProtocolWitnessTableCacheVariable:
		sp_s (p, n->kind == K_LazyProtocolWitnessTableAccessor? "lazy protocol witness table accessor for type ": "lazy protocol witness table cache variable for type ");
		sdm_print (p, k0, false);
		sp_s (p, " and conformance ");
		sdm_print (p, k1, false);
		break;
	case K_AssociatedTypeMetadataAccessor:
		sp_s (p, "associated type metadata accessor for ");
		sdm_print (p, k1, false);
		sp_s (p, " in ");
		sdm_print (p, k0, false);
		break;
	case K_BaseWitnessTableAccessor:
		sp_s (p, "base witness table accessor for ");
		sdm_print (p, k1, false);
		sp_s (p, " in ");
		sdm_print (p, k0, false);
		break;
	case K_OutlinedCopy: sdm_print_prefixed (p, "outlined copy of ", k0); break;
	case K_OutlinedConsume: sdm_print_prefixed (p, "outlined consume of ", k0); break;
	case K_OutlinedRetain: sdm_print_prefixed (p, "outlined retain of ", k0); break;
	case K_OutlinedRelease: sdm_print_prefixed (p, "outlined release of ", k0); break;
	case K_OutlinedInitializeWithTake: sdm_print_prefixed (p, "outlined init with take of ", k0); break;
	case K_OutlinedInitializeWithCopy: sdm_print_prefixed (p, "outlined init with copy of ", k0); break;
	case K_OutlinedAssignWithTake: sdm_print_prefixed (p, "outlined assign with take of ", k0); break;
	case K_OutlinedAssignWithCopy: sdm_print_prefixed (p, "outlined assign with copy of ", k0); break;
	case K_OutlinedDestroy: sdm_print_prefixed (p, "outlined destroy of ", k0); break;
	case K_OutlinedInitializeWithTakeNoValueWitness: sdm_print_prefixed (p, "outlined init with take of ", k0); break;
	case K_OutlinedInitializeWithCopyNoValueWitness: sdm_print_prefixed (p, "outlined init with copy of ", k0); break;
	case K_OutlinedAssignWithTakeNoValueWitness: sdm_print_prefixed (p, "outlined assign with take of ", k0); break;
	case K_OutlinedAssignWithCopyNoValueWitness: sdm_print_prefixed (p, "outlined assign with copy of ", k0); break;
	case K_OutlinedDestroyNoValueWitness: sdm_print_prefixed (p, "outlined destroy of ", k0); break;
	case K_OutlinedEnumTagStore: sdm_print_prefixed (p, "outlined enum tag store of ", k0); break;
	case K_OutlinedEnumProjectDataForLoad: sdm_print_prefixed (p, "outlined enum project data for load of ", k0); break;
	case K_OutlinedEnumGetTag: sdm_print_prefixed (p, "outlined enum get tag of ", k0); break;
	case K_ValueWitness:
		r_strbuf_appendf (p->sb, "%s value witness for ", n->text);
		sdm_print (p, k0, false);
		break;
	case K_TypeMetadataMangledNameRef: sdm_print_prefixed (p, "mangled name ref for type metadata for ", k0); break;
	case K_AssociatedTypeDescriptorRecord: sdm_print_prefixed (p, "reflection metadata associated type descriptor ", k0); break;
	case K_AnonymousDescriptor: sdm_print_prefixed (p, "anonymous descriptor ", k0); break;
	case K_ModuleDescriptor: sdm_print_prefixed (p, "module descriptor ", k0); break;
	case K_ExtensionDescriptor: sdm_print_prefixed (p, "extension descriptor ", k0); break;
	case K_AssocTypePath:
		sp_children (p, n, ".");
		break;
	case K_AssociatedTypeWitnessTableAccessor:
		sp_s (p, "associated type witness table accessor for ");
		sdm_print (p, k1, false);
		sp_s (p, " : ");
		sdm_print (p, sdm_kid (n, 2), false);
		sp_s (p, " in ");
		sdm_print (p, k0, false);
		break;
	case K_GlobalVariableOnceFunction:
	case K_GlobalVariableOnceToken:
		sp_s (p, n->kind == K_GlobalVariableOnceToken? "one-time initialization token for ": "one-time initialization function for ");
		if (k1 && k1->nkids == 1) {
			sdm_print (p, k1->kids[0], false);
		} else {
			sp_s (p, "(");
			sp_children (p, k1, ", ");
			sp_s (p, ")");
		}
		break;
	case K_ProtocolConformanceDescriptorRecord: sdm_print_prefixed (p, "protocol conformance descriptor runtime record for ", k0); break;
	case K_NominalTypeDescriptorRecord: sdm_print_prefixed (p, "nominal type descriptor runtime record for ", k0); break;
	case K_OpaqueTypeDescriptorRecord: sdm_print_prefixed (p, "opaque type descriptor runtime record for ", k0); break;
	case K_ProtocolDescriptorRecord: sdm_print_prefixed (p, "protocol descriptor runtime record for ", k0); break;
	case K_KeyPathGetterThunkHelper:
	case K_KeyPathSetterThunkHelper: {
		sp_s (p, n->kind == K_KeyPathGetterThunkHelper? "key path getter for ": "key path setter for ");
		sdm_print (p, k0, false);
		sp_s (p, " : ");
		int i;
		for (i = 1; i < n->nkids; i++) {
			if (n->kids[i]->kind == K_DependentGenericSignature || n->kids[i]->kind == K_IsSerialized) {
				continue;
			}
			sdm_print (p, n->kids[i], false);
			break;
		}
		if (sdm_kid_of (n, K_IsSerialized)) {
			sp_s (p, ", serialized");
		}
		break;
	}
	case K_ImplFunctionType: {
		const char *sep = "";
		int i;
		bool params = false;
		bool results = false;
		for (i = 0; i < n->nkids; i++) {
			SdmNode *k = n->kids[i];
			switch (k->kind) {
			case K_ImplEscaping:
			case K_ImplConvention:
			case K_ImplFunctionAttribute:
				sp_s (p, k->text);
				sp_s (p, " ");
				break;
			case K_ImplFunctionConvention:
				r_strbuf_appendf (p->sb, "@convention(%s) ", k0? sdm_kid (k, 0)->text: "");
				break;
			case K_DependentGenericSignature:
				sdm_print (p, k, false);
				sp_s (p, " ");
				break;
			case K_ImplParameter:
				if (!params) {
					sp_s (p, "(");
					params = true;
					sep = "";
				}
				sp_s (p, sep);
				sep = ", ";
				sp_s (p, sdm_kid (k, 0)->text);
				sp_s (p, " ");
				sdm_print (p, k->kids[k->nkids - 1], false);
				break;
			case K_ImplResult:
			case K_ImplYield:
			case K_ImplErrorResult:
				if (!params) {
					sp_s (p, "(");
					params = true;
				}
				if (!results) {
					sp_s (p, sdm_kid_of (n, K_ImplSendingResult)? ") -> sending (": ") -> (");
					results = true;
					sep = "";
				}
				sp_s (p, sep);
				sep = ", ";
				if (k->kind == K_ImplYield) {
					sp_s (p, "@yields ");
				} else if (k->kind == K_ImplErrorResult) {
					sp_s (p, "@error ");
				}
				sp_s (p, sdm_kid (k, 0)->text);
				sp_s (p, " ");
				sdm_print (p, k->kids[k->nkids - 1], false);
				break;
			default:
				break;
			}
		}
		if (!params) {
			sp_s (p, "(");
		}
		if (!results) {
			sp_s (p, ") -> (");
		}
		sp_s (p, ")");
		break;
	}
	default:
		p->invalid = true;
		break;
	}
	p->depth--;
	return res;
}

static void sdm_free(Sdm *d) {
	int i;
	for (i = 0; i < d->nall; i++) {
		free (d->all[i]->text);
		free (d->all[i]->kids);
		free (d->all[i]);
	}
	free (d->all);
	free (d->stack);
	free (d->subs);
	free (d->symrefs);
}

static char *sdm_print_global(SdmNode *g, bool sugar) {
	SdmPrinter p = { r_strbuf_new (""), 0, false, !sugar };
	sdm_print (&p, g, false);
	if (p.invalid) {
		r_strbuf_free (p.sb);
		return NULL;
	}
	return r_strbuf_drain (p.sb);
}

static char *sdm_symbolic_parse(const char *text, size_t len, SdmNode **refs, int nrefs) {
	Sdm d = { 0 };
	d.s = text;
	d.len = len;
	d.symrefs = refs;
	d.nsymrefs = nrefs;
	char *res = NULL;
	if (sdm_parse (&d) && d.nstack == 1 && d.symref_next == d.nsymrefs) {
		SdmPrinter p = { r_strbuf_new ("symbolic "), 0, false, false };
		sdm_print (&p, d.stack[0], false);
		if (p.invalid) {
			r_strbuf_free (p.sb);
		} else {
			res = r_strbuf_drain (p.sb);
		}
	}
	d.symrefs = NULL;
	sdm_free (&d);
	return res;
}

static int sdm_popcount(ut32 v) {
	int n = 0;
	for (; v; v &= v - 1) {
		n++;
	}
	return n;
}

// the 5 underscores of a reference and plain '_' markers can share a run, try the splits
static char *sdm_symbolic_try(const char *s, size_t len, SdmNode **refs, int nrefs) {
	typedef struct {
		size_t at;
		int slots;
		int literals;
		ut32 mask;
	} Run;
	Run runs[32];
	int nruns = 0;
	size_t i = 0;
	while (i < len) {
		if (s[i] != '_') {
			i++;
			continue;
		}
		size_t j = i;
		while (j < len && s[j] == '_') {
			j++;
		}
		int n = j - i;
		if (n >= 5) {
			if (nruns >= 32 || n / 5 + n % 5 > 16) {
				return NULL;
			}
			Run *r = &runs[nruns++];
			r->at = i;
			r->literals = n % 5;
			r->slots = n / 5 + n % 5;
			r->mask = (1U << r->literals) - 1;
		}
		i = j;
	}
	char *buf = malloc (len + 1);
	if (!buf) {
		return NULL;
	}
	char *res = NULL;
	int tries;
	for (tries = 0; tries < 256 && !res; tries++) {
		size_t o = 0;
		int ri = 0;
		for (i = 0; i < len;) {
			if (ri < nruns && runs[ri].at == i) {
				Run *r = &runs[ri++];
				int k;
				for (k = 0; k < r->slots; k++) {
					if (r->mask & (1U << k)) {
						buf[o++] = '_';
						i++;
					} else {
						buf[o++] = 1;
						i += 5;
					}
				}
				continue;
			}
			buf[o++] = s[i++];
		}
		buf[o] = 0;
		res = sdm_symbolic_parse (buf, o, refs, nrefs);
		// next split: advance the first run mask that has another arrangement
		int k;
		for (k = 0; k < nruns; k++) {
			Run *r = &runs[k];
			ut32 m = r->mask + 1;
			while (m < (1U << r->slots) && sdm_popcount (m) != r->literals) {
				m++;
			}
			if (m < (1U << r->slots)) {
				r->mask = m;
				break;
			}
			r->mask = (1U << r->literals) - 1;
		}
		if (k == nruns) {
			break;
		}
	}
	free (buf);
	return res;
}

// _symbolic <mangling with _____ placeholders> <referenced type manglings>
static char *swift_demangle_symbolic(const char *s) {
	const char *space = strchr (s, ' ');
	if (!space) {
		space = s + strlen (s);
	}
	Sdm refs = { 0 };
	char *tail = strdup (*space? space + 1: space);
	size_t taillen = strlen (tail);
	size_t i;
	for (i = 0; i < taillen; i++) {
		if (tail[i] == ' ') {
			tail[i] = 0;
		}
	}
	SdmNode **list = NULL;
	int nlist = 0;
	int cap = 0;
	char *res = NULL;
	refs.s = tail;
	refs.len = taillen;
	// each referenced entity is a separate mangling sharing one substitution table
	while (refs.pos < refs.len) {
		size_t end = refs.pos;
		while (end < taillen && tail[end]) {
			end++;
		}
		refs.len = end;
		refs.nstack = 0;
		if (!sdm_parse (&refs) || refs.nstack != 1 || !sdm_grow (&list, &nlist, &cap)) {
			goto out;
		}
		SdmNode *n = refs.stack[0];
		list[nlist++] = n->kind == K_Type? n: sdm_type (&refs, n);
		refs.pos = end + 1;
		refs.len = taillen;
	}
	res = sdm_symbolic_try (s, space - s, list, nlist);
out:
	free (list);
	sdm_free (&refs);
	free (tail);
	return res;
}

static char *swift_demangle_nodes_sugar(const char *s, bool sugar) {
	if (r_str_startswith (s, "_symbolic ")) {
		return swift_demangle_symbolic (s + strlen ("_symbolic "));
	}
	if (*s == '_') {
		s++;
	}
	size_t skip = 2;
	if (*s == 's' && isdigit ((ut8)s[1])) {
		// bare swift 5 symbol without the dollar
		skip = 1;
	} else if (!r_str_startswith (s, "$s") && !r_str_startswith (s, "$S") && !r_str_startswith (s, "$e")) {
		return NULL;
	}
	Sdm d = { 0 };
	d.s = s + skip;
	d.len = strlen (d.s);
	char *res = NULL;
	SdmNode *g = sdm_global (&d);
	if (g) {
		res = sdm_print_global (g, sugar);
	}
	sdm_free (&d);
	return res;
}

static char *swift_demangle_nodes(const char *s) {
	return swift_demangle_nodes_sugar (s, true);
}
