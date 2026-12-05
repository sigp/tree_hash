#![recursion_limit = "256"]
mod attrs;

use crate::attrs::{EnumBehaviour, StructBehaviour, StructOpts, VariantOpts};
use darling::{FromDeriveInput, FromMeta};
use proc_macro::TokenStream;
use proc_macro2::{Delimiter, TokenTree};
use quote::{quote, ToTokens};
use std::collections::HashSet;
use std::convert::TryInto;
use syn::ext::IdentExt;
use syn::{parse_macro_input, Attribute, DataEnum, DataStruct, DeriveInput, Ident, Type};

/// The highest possible union selector value (higher values are reserved for backwards compatible
/// extensions).
const MAX_UNION_SELECTOR: u8 = 127;

/// Return a Vec of the hashable fields of a struct, and each field's type and optional cache field.
///
/// # Panics
/// Any unnamed struct field (like in a tuple struct) will raise a panic at compile time.
fn get_hashable_fields_and_their_caches(
    struct_data: &syn::DataStruct,
) -> Vec<(&syn::Ident, syn::Type)> {
    struct_data
        .fields
        .iter()
        .filter_map(|f| {
            if should_skip_hashing(f) {
                None
            } else {
                let ident = f
                    .ident
                    .as_ref()
                    .expect("tree_hash_derive only supports named struct fields");
                Some((ident, f.ty.clone()))
            }
        })
        .collect()
}

/// Returns true if some field has an attribute declaring it should not be hashed.
///
/// The field attribute is: `#[tree_hash(skip_hashing)]`
fn should_skip_hashing(field: &syn::Field) -> bool {
    field.attrs.iter().any(|attr| {
        is_tree_hash_attr(attr)
            && attr
                .parse_args::<Ident>()
                .is_ok_and(|ident| ident == "skip_hashing")
    })
}

/// Check that an enum variant has exactly one unnamed (tuple) field, panicking otherwise.
///
/// The generated match patterns are tuple patterns (`Enum::Variant(ref inner)`), so a variant with
/// a named field would otherwise fail with a confusing error in the generated code.
fn check_variant_has_single_unnamed_field(variant: &syn::Variant) {
    let has_single_unnamed_field = matches!(
        &variant.fields,
        syn::Fields::Unnamed(fields) if fields.unnamed.len() == 1
    );
    if !has_single_unnamed_field {
        panic!(
            "TreeHash can only be derived for enums where each variant has a single unnamed field \
             (variant \"{}\" does not)",
            variant.ident
        );
    }
}

/// The shape of one named field, as `tree_hash::FieldShape` tokens.
///
/// SSZ names the field without the raw identifier prefix `r#`.
fn field_shape_tokens(ident: &Ident, ty: &Type) -> proc_macro2::TokenStream {
    let name = ident.unraw().to_string();
    quote! {
        tree_hash::FieldShape::new(#name, <#ty as tree_hash::TreeHash>::MERKLE_SHAPE)
    }
}

/// The single field type of an enum variant.
///
/// # Panics
/// A variant without exactly one unnamed field raises a panic at compile time.
fn variant_type(variant: &syn::Variant) -> &Type {
    check_variant_has_single_unnamed_field(variant);
    &variant
        .fields
        .iter()
        .next()
        .expect("the variant has exactly one unnamed field")
        .ty
}

/// The type whose tree a value of this type builds, through outer borrows and grouping.
///
/// `&T` has the shape of `T`, and outer parentheses and invisible groups are syntax only.
/// These are language forms.
/// A path such as `Arc<T>` is not unwrapped: a proc macro cannot tell which `Arc` it names.
fn hashed_type(ty: &Type) -> &Type {
    match ty {
        Type::Group(group) => hashed_type(&group.elem),
        Type::Paren(paren) => hashed_type(&paren.elem),
        Type::Reference(reference) if reference.mutability.is_none() => {
            hashed_type(&reference.elem)
        }
        _ => ty,
    }
}

/// The identity of a type as its tokens, or none when tokens cannot tell two types apart.
///
/// Dropped: spacing, invisible groups at any depth, raw identifier prefixes, and the outer parentheses and outer shared borrows.
/// Two spellings of one token sequence then compare equal.
///
/// Nested parentheses are kept, so `Wrap<(Opaque)>` and `Wrap<Opaque>` compare unequal.
/// That errs on the safe side: such a pair is checked by shape, and refused as unknown without one.
///
/// A `$crate` path names a type of whichever crate defined the macro, so it has no identity here.
/// Aliases cannot be resolved either: two aliases of one type compare unequal.
fn type_identity(ty: &Type) -> Option<Vec<String>> {
    /// Pushes the normalized tokens, and answers false on a `$crate` path.
    fn push_tokens(stream: proc_macro2::TokenStream, out: &mut Vec<String>) -> bool {
        for token in stream {
            match token {
                TokenTree::Group(group) => {
                    let (open, close) = match group.delimiter() {
                        Delimiter::Parenthesis => ("(", ")"),
                        Delimiter::Brace => ("{", "}"),
                        Delimiter::Bracket => ("[", "]"),
                        // A macro-substituted type arrives wrapped in an invisible group.
                        Delimiter::None => ("", ""),
                    };
                    if !open.is_empty() {
                        out.push(open.to_string());
                    }
                    if !push_tokens(group.stream(), out) {
                        return false;
                    }
                    if !close.is_empty() {
                        out.push(close.to_string());
                    }
                }
                // `>>` and `> >` close the same two generic lists.
                TokenTree::Punct(punct) => out.push(punct.as_char().to_string()),
                TokenTree::Ident(ident) => {
                    let ident = ident.unraw().to_string();
                    if ident == "$crate" {
                        return false;
                    }
                    out.push(ident);
                }
                TokenTree::Literal(literal) => out.push(literal.to_string()),
            }
        }
        true
    }
    let mut out = Vec::new();
    push_tokens(hashed_type(ty).to_token_stream(), &mut out).then_some(out)
}

/// Whether two types are one type by their tokens alone.
fn same_type_tokens(left: &Type, right: &Type) -> bool {
    matches!((type_identity(left), type_identity(right)), (Some(left), Some(right)) if left == right)
}

/// Implements `tree_hash::TreeHash` for a type.
///
/// Fields are hashed in the order they are defined.
///
/// The implementation declares the Merkle shape of the type.
/// A legacy union, and a transparent enum over several types, keep the opaque default.
///
/// The shape of a container names the shape of each hashed field, so every hashed field type implements `TreeHash`.
/// A field behind a custom `Deref` wrapper needs an impl for the wrapper; `Box`, `Rc`, `Arc` and `&T` have one.
///
/// EIP-8016 makes a compatible union illegal when two options have incompatible Merkleization.
/// Such a union fails to compile once its shape is evaluated.
/// Without type or constant parameters, that happens where the union is declared.
/// An instance of a generic union is checked when its shape is evaluated: when a function that hashes it is built, or when a non-generic item reads its shape.
/// So `cargo check` may accept an illegal instance of a generic union that `cargo build` refuses.
#[proc_macro_derive(TreeHash, attributes(tree_hash))]
pub fn tree_hash_derive(input: TokenStream) -> TokenStream {
    let item = parse_macro_input!(input as DeriveInput);
    let opts = match StructOpts::from_derive_input(&item) {
        Ok(opts) => opts,
        // Emit `darling`'s own spanned compile errors rather than panicking, so the diagnostic
        // points at the offending attribute instead of the whole derive.
        Err(e) => return e.write_errors().into(),
    };
    let enum_opt = opts.enum_behaviour;
    let struct_opt = opts.struct_behaviour;

    match (&item.data, enum_opt, struct_opt) {
        (syn::Data::Struct(s), enum_opt, struct_opt) => {
            if enum_opt.is_some() {
                panic!("enum_behaviour is invalid for structs");
            }
            let struct_behaviour = struct_opt.unwrap_or_default();
            tree_hash_derive_struct(&item, s, struct_behaviour, opts.active_fields)
        }
        (syn::Data::Enum(_), None, _) => panic!(
            "enums require an \"enum_behaviour\" attribute with a value of \"transparent\", \
             \"union\" or \"compatible_union\", e.g., #[tree_hash(enum_behaviour = \
             \"transparent\")]"
        ),
        (syn::Data::Enum(s), Some(enum_behaviour), struct_opt) => {
            if struct_opt.is_some() {
                panic!("struct_behaviour is invalid for enums");
            }
            if opts.active_fields.is_some() {
                panic!("active_fields is invalid for enums");
            }
            match enum_behaviour {
                EnumBehaviour::Transparent => tree_hash_derive_enum_transparent(&item, s),
                EnumBehaviour::Union | EnumBehaviour::CompatibleUnion => {
                    tree_hash_derive_enum_union(&item, s, enum_behaviour)
                }
            }
        }
        _ => panic!("tree_hash_derive only supports structs and enums"),
    }
}

fn tree_hash_derive_struct(
    item: &DeriveInput,
    struct_data: &DataStruct,
    struct_behaviour: StructBehaviour,
    active_fields_opt: Option<attrs::ActiveFields>,
) -> TokenStream {
    let name = &item.ident;
    let (impl_generics, ty_generics, where_clause) = &item.generics.split_for_impl();

    let fields = get_hashable_fields_and_their_caches(struct_data);
    let idents: Vec<&Ident> = fields.iter().map(|(ident, _)| *ident).collect();
    let field_shapes = fields
        .iter()
        .map(|(ident, ty)| field_shape_tokens(ident, ty));

    let hasher_init = if let StructBehaviour::ProgressiveContainer = struct_behaviour {
        quote! { tree_hash::ProgressiveMerkleHasher::new() }
    } else {
        let num_leaves = idents.len();
        quote! { tree_hash::MerkleHasher::with_leaves(#num_leaves) }
    };

    // Compute the field hashes while accounting for inactive fields which hash as 0x0.
    //
    // The `mixin_logic` is the expression to mix in the `active_fields` in the case of a
    // progressive container.
    let merkle_shape;
    let (field_hashes, mixin_logic) = if let StructBehaviour::ProgressiveContainer =
        struct_behaviour
    {
        let Some(active_fields) = active_fields_opt else {
            panic!("active_fields must be provided for progressive_container");
        };

        // Map each `active_fields` entry to a leaf: an active entry consumes the next hashable
        // struct field (fields marked `#[tree_hash(skip_hashing)]` are already excluded from
        // `idents`), while an inactive entry contributes a zero leaf so that chunk positions
        // (and therefore gindices) stay stable.
        let mut active_field_index = 0;
        let mut field_hashes: Vec<proc_macro2::TokenStream> = vec![];
        for active in &active_fields.active_fields {
            if *active {
                let Some(ident) = idents.get(active_field_index) else {
                    panic!(
                        "active_fields is inconsistent with struct fields. \
                             index: {active_field_index}, hashable fields: {}",
                        idents.len()
                    )
                };
                active_field_index += 1;
                field_hashes.push(quote! { self.#ident.tree_hash_root() });
            } else {
                field_hashes.push(quote! { tree_hash::Hash256::ZERO });
            }
        }

        // Every hashable field must be claimed by an active entry. Without this check an
        // under-specified `active_fields` would silently drop trailing fields from the hash.
        // (The over-specified case is already caught above by `idents.get(..)` returning
        // `None`.)
        assert_eq!(
            active_field_index,
            idents.len(),
            "active_fields has {active_field_index} active entries but the struct has {} \
                 hashable fields (fields marked #[tree_hash(skip_hashing)] are not counted)",
            idents.len()
        );

        let packed_active_fields = active_fields.packed_tokens();
        let active_fields_len = attrs::ACTIVE_FIELDS_PACKED_BYTES_LEN;
        let layout = &active_fields.active_fields;
        merkle_shape = quote! {
            const MERKLE_SHAPE: &'static tree_hash::MerkleShape =
                &tree_hash::MerkleShape::progressive_container(
                    &[#(#layout),*],
                    &[#(#field_shapes),*],
                );
        };

        let mixin_logic = quote! {
            const ACTIVE_FIELDS: [u8; #active_fields_len] = #packed_active_fields;
            // The packed active_fields must occupy exactly one chunk for `mix_in_active_fields`.
            const _: () = assert!(#active_fields_len == tree_hash::BYTES_PER_CHUNK);
            tree_hash::mix_in_active_fields(&container_root, ACTIVE_FIELDS)
        };

        (field_hashes, mixin_logic)
    } else {
        if active_fields_opt.is_some() {
            panic!("active_fields is only valid with struct_behaviour = \"progressive_container\"");
        }
        // SSZ forbids a container with no fields, so a struct with no hashed field has no shape.
        // It keeps the opaque default: it still compiles and hashes, and no union accepts it.
        merkle_shape = if idents.is_empty() {
            quote! {}
        } else {
            quote! {
                const MERKLE_SHAPE: &'static tree_hash::MerkleShape =
                    &tree_hash::MerkleShape::container(&[#(#field_shapes),*]);
            }
        };
        (
            idents
                .into_iter()
                .map(|ident| quote! { self.#ident.tree_hash_root() })
                .collect(),
            quote! { container_root },
        )
    };

    let output = quote! {
        impl #impl_generics tree_hash::TreeHash for #name #ty_generics #where_clause {
            #merkle_shape

            fn tree_hash_type() -> tree_hash::TreeHashType {
                // There is no specific type for progressive containers, although we could consider
                // adding one in future if it would prove useful.
                //
                // See: https://github.com/sigp/tree_hash/issues/44
                tree_hash::TreeHashType::Container
            }

            fn tree_hash_packed_encoding(&self) -> tree_hash::PackedEncoding {
                unreachable!("Struct should never be packed.")
            }

            fn tree_hash_packing_factor() -> usize {
                unreachable!("Struct should never be packed.")
            }

            fn tree_hash_root(&self) -> tree_hash::Hash256 {
                let mut hasher = #hasher_init;

                #(
                    hasher.write(#field_hashes.as_slice())
                        .expect("tree hash derive should not apply too many leaves");
                )*

                let container_root = hasher.finish().expect("tree hash derive should not have a remaining buffer");

                #mixin_logic
            }
        }
    };
    output.into()
}

/// Derive `TreeHash` for an enum in the "transparent" method.
///
/// The "transparent" method is distinct from the "union" method specified in the SSZ specification.
/// When using "transparent", the enum will be ignored and the contained field will be hashed as if
/// the enum does not exist.
///
///## Limitations
///
/// Only supports:
/// - Enums with a single field per variant, where
///     - All fields are "container" types.
///
/// ## Panics
///
/// Will panic at compile-time if the single field requirement isn't met, but will panic *at run
/// time* if the container type requirement isn't met.
fn tree_hash_derive_enum_transparent(
    derive_input: &DeriveInput,
    enum_data: &DataEnum,
) -> TokenStream {
    let name = &derive_input.ident;
    let (impl_generics, ty_generics, where_clause) = &derive_input.generics.split_for_impl();

    // Selectors (whether from a `tree_hash` or `ssz` attribute) are never mixed in by a
    // transparent enum, so reject them rather than silently ignoring them.
    assert!(
        parse_variant_opts(enum_data)
            .iter()
            .all(|opt| opt.selector.is_none()),
        "specifying the selector in a transparent enum is not supported"
    );

    let (patterns, type_exprs): (Vec<_>, Vec<_>) = enum_data
        .variants
        .iter()
        .map(|variant| {
            let variant_name = &variant.ident;
            let ty = variant_type(variant);

            let pattern = quote! {
                #name::#variant_name(ref inner)
            };

            let type_expr = quote! {
                <#ty as tree_hash::TreeHash>::tree_hash_type()
            };
            (pattern, type_expr)
        })
        .unzip();

    // A transparent enum hashes as the type its value holds.
    //
    // It has one shape only when every variant holds one type.
    // Otherwise no single tree describes it, and it keeps the opaque default.
    let variant_types: Vec<&Type> = enum_data.variants.iter().map(variant_type).collect();
    let merkle_shape = match variant_types.split_first() {
        Some((first, rest)) if rest.iter().all(|ty| same_type_tokens(first, ty)) => {
            quote! {
                const MERKLE_SHAPE: &'static tree_hash::MerkleShape =
                    <#first as tree_hash::TreeHash>::MERKLE_SHAPE;
            }
        }
        _ => quote! {},
    };

    let output = quote! {
        impl #impl_generics tree_hash::TreeHash for #name #ty_generics #where_clause {
            #merkle_shape

            fn tree_hash_type() -> tree_hash::TreeHashType {
                #(
                    assert_eq!(
                        #type_exprs,
                        tree_hash::TreeHashType::Container,
                        "all variants must be of container type"
                    );
                )*
                tree_hash::TreeHashType::Container
            }

            fn tree_hash_packed_encoding(&self) -> tree_hash::PackedEncoding {
                unreachable!("Enum should never be packed")
            }

            fn tree_hash_packing_factor() -> usize {
                unreachable!("Enum should never be packed")
            }

            fn tree_hash_root(&self) -> tree_hash::Hash256 {
                match self {
                    #(
                        #patterns => inner.tree_hash_root(),
                    )*
                }
            }
        }
    };
    output.into()
}

/// Derive `TreeHash` for an `enum` following the compatible union or ordinary union SSZ spec.
///
/// The union selectors for a compatible union MUST be defined using the variant attribute:
///
/// - `tree_hash(selector = "X")`
///
/// The union selectors for an ordinary union will be determined based upon the order in which the
/// enum variants are defined. E.g., the top-most variant in the enum will have a selector of `0`,
/// the variant beneath it will have a selector of `1` and so on.
///
/// A compatible union also declares its shape, and refuses incompatible options at compile time.
///
/// # Limitations
///
/// Only supports enums where each variant has a single field.
fn tree_hash_derive_enum_union(
    derive_input: &DeriveInput,
    enum_data: &DataEnum,
    enum_behaviour: EnumBehaviour,
) -> TokenStream {
    let name = &derive_input.ident;
    let (impl_generics, ty_generics, where_clause) = &derive_input.generics.split_for_impl();

    // Parse variant-level configuration.
    let variant_opts = parse_variant_opts(enum_data);

    let patterns: Vec<_> = enum_data
        .variants
        .iter()
        .map(|variant| {
            let variant_name = &variant.ident;

            check_variant_has_single_unnamed_field(variant);

            quote! {
                #name::#variant_name(ref inner)
            }
        })
        .collect();

    let union_selectors = match enum_behaviour {
        EnumBehaviour::CompatibleUnion => get_compatible_union_selectors(enum_data, &variant_opts),
        EnumBehaviour::Union => {
            // For now we don't allow selectors in ordinary unions to be set manually.
            assert!(
                variant_opts.iter().all(|opt| opt.selector.is_none()),
                "specifying the selector in a regular union is not supported"
            );
            compute_union_selectors(patterns.len())
        }
        EnumBehaviour::Transparent => unreachable!("union code called for transparent enum"),
    };

    // A legacy union is no SSZ type any more, so it keeps the opaque default shape.
    let (merkle_shape, require_shape) = match enum_behaviour {
        EnumBehaviour::CompatibleUnion => {
            // A generic union is checked when an instance's root is compiled.
            // Only then are its option types known.
            //
            // The check folds away: the shape is a constant and the root never reads it.
            let require_shape = quote! {
                let _ = <Self as tree_hash::TreeHash>::MERKLE_SHAPE;
            };
            // Without type or constant parameters, the checks are evaluated where the union is declared.
            (
                compatible_union_merkle_shape(name, enum_data, &union_selectors),
                require_shape,
            )
        }
        EnumBehaviour::Union | EnumBehaviour::Transparent => (quote! {}, quote! {}),
    };

    let output = quote! {
        impl #impl_generics tree_hash::TreeHash for #name #ty_generics #where_clause {
            #merkle_shape

            fn tree_hash_type() -> tree_hash::TreeHashType {
                tree_hash::TreeHashType::Container
            }

            fn tree_hash_packed_encoding(&self) -> tree_hash::PackedEncoding {
                unreachable!("Enum should never be packed")
            }

            fn tree_hash_packing_factor() -> usize {
                unreachable!("Enum should never be packed")
            }

            fn tree_hash_root(&self) -> tree_hash::Hash256 {
                #require_shape
                match self {
                    #(
                        #patterns => {
                            let root = inner.tree_hash_root();
                            let selector = #union_selectors;
                            tree_hash::mix_in_selector(&root, selector)
                                .expect("derive macro should prevent out-of-bounds selectors")
                        },
                    )*
                }
            }
        }
    };
    output.into()
}

/// The `MERKLE_SHAPE` item of a compatible union, which checks every pair of options.
///
/// EIP-8016, illegal types, quoted:
///
/// ```text
/// `CompatibleUnion({selector: type})` with a type option that has incompatible Merkleization with another type option are illegal.
/// ```
///
/// Each pair of options of two different types gets one assertion, in its own constant.
///
/// The first rule of EIP-8016, that a type is compatible with itself, needs type identity.
/// A constant cannot compare types, so two options are one type here when their tokens are equal.
/// That holds for a whole option only: one type deeper inside two options still needs a shape.
fn compatible_union_merkle_shape(
    name: &Ident,
    enum_data: &DataEnum,
    selectors: &[u8],
) -> proc_macro2::TokenStream {
    let options: Vec<(&Ident, &Type, u8)> = enum_data
        .variants
        .iter()
        .zip(selectors)
        .map(|(variant, selector)| (&variant.ident, variant_type(variant), *selector))
        .collect();

    let mut checks = Vec::new();
    for (index, (left_variant, left_type, left_selector)) in options.iter().enumerate() {
        for (right_variant, right_type, right_selector) in &options[index + 1..] {
            // EIP-8016: types are compatible with themselves.
            //
            // Two options spelled with one type are one type, so the pair needs no check.
            if same_type_tokens(left_type, right_type) {
                continue;
            }
            let pair = format!(
                "options `{left_variant}` (selector {left_selector}) and `{right_variant}` \
                 (selector {right_selector}) of compatible union `{name}`"
            );
            let incompatible =
                format!("EIP-8016 illegal type: {pair} have incompatible Merkleization");
            let unknown = format!(
                "EIP-8016 compatibility of {pair} is unknown: a type they hold does not \
                 define its shape; declare `TreeHash::MERKLE_SHAPE` for the type without one; \
                 options of one type are accepted only when spelled with the same path (not \
                 `$crate`)"
            );
            // Each pair is its own constant, evaluated in the crate that declares the union.
            checks.push(quote! {
                const {
                    match tree_hash::MerkleShape::compatibility(
                        <#left_type as tree_hash::TreeHash>::MERKLE_SHAPE,
                        <#right_type as tree_hash::TreeHash>::MERKLE_SHAPE,
                    ) {
                        tree_hash::Compatibility::Compatible => {}
                        tree_hash::Compatibility::Incompatible => ::core::panic!(#incompatible),
                        tree_hash::Compatibility::Unknown => ::core::panic!(#unknown),
                    }
                };
            });
        }
    }

    let option_shapes = options.iter().map(|(_, ty, selector)| {
        quote! {
            tree_hash::UnionOptionShape::new(#selector, <#ty as tree_hash::TreeHash>::MERKLE_SHAPE)
        }
    });

    // A legal pair of wide options can take more steps than the compiler allows a constant by default.
    // The check always ends, since shapes are finite and acyclic, so the lint is allowed.
    quote! {
        #[allow(long_running_const_eval, reason = "a legal wide pair may run long, and always ends")]
        const MERKLE_SHAPE: &'static tree_hash::MerkleShape = {
            #(#checks)*
            &tree_hash::MerkleShape::compatible_union(&[#(#option_shapes),*])
        };
    }
}

fn parse_variant_opts(enum_data: &DataEnum) -> Vec<VariantOpts> {
    enum_data
        .variants
        .iter()
        .map(|variant| {
            let tree_hash_attrs = variant
                .attrs
                .iter()
                .filter(|attr| is_tree_hash_attr(attr))
                .collect::<Vec<_>>();
            let ssz_attrs = variant
                .attrs
                .iter()
                .filter(|attr| is_ssz_attr(attr))
                .collect::<Vec<_>>();

            // Check for duplicate `tree_hash` attributes.
            // Checking duplicate `ssz` attributes is the job of the `ssz_derive` macro.
            if tree_hash_attrs.len() > 1 {
                panic!("more than one variant-level \"tree_hash\" attribute provided");
            }

            let variant_name = &variant.ident;
            let parse_opts = |meta: &syn::Meta| {
                VariantOpts::from_meta(meta).unwrap_or_else(|e| {
                    panic!(
                        "failed to parse variant attribute for \"{variant_name}\": {e}; \
                         note that `selector` must be an integer in 1..={MAX_UNION_SELECTOR}"
                    )
                })
            };

            let tree_hash_opts = tree_hash_attrs
                .first()
                .map(|attr| parse_opts(&attr.meta))
                .unwrap_or_default();
            let ssz_opts = ssz_attrs
                .first()
                .map(|attr| parse_opts(&attr.meta))
                .unwrap_or_default();

            // Merge the `tree_hash` and `ssz` opts field-by-field, so that an attribute which is
            // present but does not set `selector` (e.g. one carrying only ssz-specific keys) does
            // not conflict with one that does.
            if let (Some(tree_hash_selector), Some(ssz_selector)) =
                (tree_hash_opts.selector, ssz_opts.selector)
            {
                assert_eq!(
                    tree_hash_selector, ssz_selector,
                    "inconsistent selectors in \"tree_hash\" and \"ssz\" attributes for variant \
                     \"{variant_name}\""
                );
            }
            VariantOpts {
                selector: tree_hash_opts.selector.or(ssz_opts.selector),
            }
        })
        .collect()
}

/// Predicate for determining whether an attribute is a `tree_hash` attribute.
fn is_tree_hash_attr(attr: &Attribute) -> bool {
    is_attr_with_ident(attr, "tree_hash")
}

fn is_ssz_attr(attr: &Attribute) -> bool {
    is_attr_with_ident(attr, "ssz")
}

/// Predicate for determining whether an attribute has the given `ident` as its path.
fn is_attr_with_ident(attr: &Attribute, ident: &str) -> bool {
    attr.path()
        .get_ident()
        .is_some_and(|attr_ident| *attr_ident == ident)
}

fn compute_union_selectors(num_variants: usize) -> Vec<u8> {
    let union_selectors = (0..num_variants)
        .map(|i| {
            i.try_into()
                .expect("union selector exceeds u8::max_value, union has too many variants")
        })
        .collect::<Vec<u8>>();

    let highest_selector = union_selectors
        .last()
        .copied()
        .expect("0-variant union is not permitted");

    assert!(
        highest_selector <= MAX_UNION_SELECTOR,
        "union selector {} exceeds limit of {}, enum has too many variants",
        highest_selector,
        MAX_UNION_SELECTOR
    );

    union_selectors
}

fn get_compatible_union_selectors(enum_data: &DataEnum, variant_opts: &[VariantOpts]) -> Vec<u8> {
    assert!(
        !enum_data.variants.is_empty(),
        "0-variant union is not permitted"
    );

    let mut seen_selectors = HashSet::new();
    enum_data
        .variants
        .iter()
        .zip(variant_opts.iter())
        .map(|(variant, variant_opt)| {
            let variant_name = &variant.ident;
            let Some(selector) = variant_opt.selector else {
                panic!("you must define a selector for variant \"{variant_name}\"");
            };
            if selector == 0 || selector > MAX_UNION_SELECTOR {
                panic!(
                    "selector = {selector} for variant \"{variant_name}\" is illegal in a \
                     compatible union"
                );
            }
            if !seen_selectors.insert(selector) {
                panic!(
                    "selector = {selector} for variant \"{variant_name}\" is used more than once"
                );
            }
            selector
        })
        .collect()
}
