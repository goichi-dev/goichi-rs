use proc_macro2::{Span, TokenStream};
use quote::{format_ident, quote};
use syn::ext::IdentExt;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{Attribute, Data, DeriveInput, Field, Fields, LitStr, Meta, Token};

use crate::{Names, SerdeField, facts, string};

const NOT_A_STRUCT: &str = "Input can be derived for a struct with named fields only";
const CONTAINER: [&str; 3] = ["rename_all", "deny_unknown_fields", "rename"];

#[derive(Clone, Copy, PartialEq)]
pub enum Source {
    Path,
    Query,
    Header,
}

impl Source {
    const ALL: [Self; 3] = [Self::Path, Self::Query, Self::Header];

    fn name(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Header => "header",
        }
    }
}

/// Where a field comes from and the name it has there.
pub struct From {
    pub source: Source,
    pub name: String,
    at: Span,
}

struct Part<'a> {
    fields: Vec<(&'a Field, Option<From>)>,
}

pub fn expand(input: &DeriveInput) -> syn::Result<TokenStream> {
    let wrong = || syn::Error::new(input.ident.span(), NOT_A_STRUCT);
    let Data::Struct(data) = &input.data else {
        return Err(wrong());
    };
    let Fields::Named(fields) = &data.fields else {
        return Err(wrong());
    };
    if let Some(param) = input.generics.params.first() {
        return Err(syn::Error::new(
            param.span(),
            "Input needs a struct without parameters: what a request sends is owned by the struct",
        ));
    }
    container_attrs(&input.attrs)?;
    let names = Names::of(&input.attrs)?;
    let mut from = Vec::new();
    for field in &fields.named {
        from.push(source_of(field, &names)?);
    }
    unique(&from)?;

    let mut body = Part { fields: Vec::new() };
    let mut parts = Source::ALL.map(|_| Part { fields: Vec::new() });
    for (field, from) in fields.named.iter().zip(from) {
        match &from {
            Some(f) => parts[f.source as usize].fields.push((field, from)),
            None => body.fields.push((field, None)),
        }
    }

    let mut structs = Vec::new();
    let mut reads = Vec::new();
    let mut docs = Vec::new();
    let mut set = Vec::new();
    for (source, part) in Source::ALL.iter().zip(&parts) {
        if part.fields.is_empty() {
            continue;
        }
        let ty = format_ident!("__Goichi{}", capital(source.name()));
        let var = format_ident!("__goichi_{}", source.name());
        let fact = part_facts(part, &names)?;
        let known: Vec<&str> = part
            .fields
            .iter()
            .filter_map(|(_, from)| from.as_ref().map(|f| f.name.as_str()))
            .collect();
        structs.push(part_struct(input, &ty, part, Some(*source))?);
        let read = format_ident!("{}", source.name());
        reads.push(match source {
            Source::Query => quote!(let #var: #ty = ::goichi::__private::#read(c)?;),
            _ => quote!(let #var: #ty = ::goichi::__private::#read(c, &[#(#known),*])?;),
        });
        docs.push(quote!(#read: ::core::option::Option::Some(
            ::goichi::__private::Part::new::<#ty>(&[#(#known),*], |describer| { #fact })
        ),));
        set.extend(part.fields.iter().map(|(field, _)| {
            let ident = &field.ident;
            quote!(#ident: #var.#ident,)
        }));
    }
    if !body.fields.is_empty() {
        let ty = format_ident!("__GoichiBody");
        let fact = part_facts(&body, &names)?;
        structs.push(part_struct(input, &ty, &body, None)?);
        reads.push(quote!(let __goichi_body: #ty = ::goichi::__private::body(c).await?;));
        docs.push(quote!(body: ::core::option::Option::Some(
            ::goichi::__private::Part::new::<#ty>(&[], |describer| { #fact })
        ),));
        set.extend(body.fields.iter().map(|(field, _)| {
            let ident = &field.ident;
            quote!(#ident: __goichi_body.#ident,)
        }));
    }

    let name = &input.ident;
    Ok(quote! {
        #[allow(clippy::all, clippy::pedantic, clippy::nursery)]
        const _: () = {
            #(#structs)*

            #[automatically_derived]
            impl ::goichi::Input for #name {
                #[allow(unused_variables)]
                async fn read(c: &mut ::goichi::Context) -> ::goichi::Result<Self> {
                    #(#reads)*
                    ::core::result::Result::Ok(Self { #(#set)* })
                }

                fn docs() -> ::goichi::__private::InputDocs {
                    #[allow(unused_imports)]
                    use ::goichi::__private::{NoFacts as _, Facts as _};
                    #[allow(clippy::needless_update)]
                    ::goichi::__private::InputDocs {
                        #(#docs)*
                        ..::core::default::Default::default()
                    }
                }
            }
        };
    })
}

fn capital(name: &str) -> String {
    let (first, rest) = name.split_at(1);
    first.to_ascii_uppercase() + rest
}

fn part_facts(part: &Part<'_>, names: &Names) -> syn::Result<TokenStream> {
    part.fields
        .iter()
        .map(|(field, from)| facts(field, names, from.as_ref()))
        .collect()
}

/// The struct serde fills from one part of the request. What it does not hold cannot be sent there.
fn part_struct(
    input: &DeriveInput,
    ty: &syn::Ident,
    part: &Part<'_>,
    source: Option<Source>,
) -> syn::Result<TokenStream> {
    let mut attrs = Vec::new();
    for attr in &input.attrs {
        let metas = serde_metas(attr);
        let kept: Vec<&Meta> = metas
            .iter()
            .filter(|m| match source {
                None => !m.path().is_ident("rename"),
                Some(Source::Query) => m.path().is_ident("deny_unknown_fields"),
                Some(_) => false,
            })
            .collect();
        if !kept.is_empty() {
            attrs.push(quote!(#[serde(#(#kept),*)]));
        }
        if source.is_none() && (attr.path().is_ident("doc") || attr.path().is_ident("schemars")) {
            attrs.push(quote!(#attr));
        }
    }
    let whole = match &input.data {
        Data::Struct(data) => data.fields.len() == part.fields.len(),
        _ => false,
    };
    let title = if whole {
        input.ident.unraw().to_string()
    } else {
        format!("{}Body", input.ident.unraw())
    };
    let mut fields = Vec::new();
    for (field, from) in &part.fields {
        fields.push(part_field(field, from.as_ref()));
    }
    Ok(quote! {
        #[derive(::goichi::__private::serde::Deserialize, ::goichi::schemars::JsonSchema)]
        #[serde(crate = "::goichi::__private::serde")]
        #[schemars(crate = "::goichi::schemars", rename = #title)]
        #(#attrs)*
        struct #ty { #(#fields)* }
    })
}

fn part_field(field: &Field, from: Option<&From>) -> TokenStream {
    let ident = &field.ident;
    let ty = &field.ty;
    let mut attrs = Vec::new();
    for attr in &field.attrs {
        let path = attr.path();
        if path.is_ident("serde") && from.is_some() {
            let metas = serde_metas(attr);
            let kept: Vec<&Meta> = metas
                .iter()
                .filter(|m| !m.path().is_ident("rename"))
                .collect();
            if !kept.is_empty() {
                attrs.push(quote!(#[serde(#(#kept),*)]));
            }
        } else if ["serde", "schemars", "validate", "doc"]
            .iter()
            .any(|name| path.is_ident(name))
        {
            attrs.push(quote!(#attr));
        }
    }
    if let Some(From { name, .. }) = from {
        attrs.push(quote!(#[serde(rename = #name)]));
    }
    quote!(#(#attrs)* #ident: #ty,)
}

fn serde_metas(attr: &Attribute) -> Vec<Meta> {
    if !attr.path().is_ident("serde") {
        return Vec::new();
    }
    attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
        .map(|list| list.into_iter().collect())
        .unwrap_or_default()
}

fn container_attrs(attrs: &[Attribute]) -> syn::Result<()> {
    for attr in attrs {
        if attr.path().is_ident("input") {
            return Err(syn::Error::new(
                attr.span(),
                "`input` belongs to the fields",
            ));
        }
        for meta in serde_metas(attr) {
            if !CONTAINER.iter().any(|name| meta.path().is_ident(name)) {
                return Err(syn::Error::new(
                    meta.span(),
                    "Input understands `rename_all` and `deny_unknown_fields` here: put `default` on the fields",
                ));
            }
        }
    }
    Ok(())
}

fn unique(from: &[Option<From>]) -> syn::Result<()> {
    let from: Vec<&From> = from.iter().flatten().collect();
    for (i, a) in from.iter().enumerate() {
        for b in &from[..i] {
            let same = match a.source {
                Source::Header => a.name.eq_ignore_ascii_case(&b.name),
                _ => a.name == b.name,
            };
            if a.source == b.source && same {
                return Err(syn::Error::new(
                    a.at,
                    format!("two fields read the {} `{}`", a.source.name(), a.name),
                ));
            }
        }
    }
    Ok(())
}

/// Reads `#[input(path)]`, `#[input(query = "q")]` and `#[input(header = "X-Tenant")]`.
pub fn source_of(field: &Field, names: &Names) -> syn::Result<Option<From>> {
    let mut found: Option<From> = None;
    for attr in field.attrs.iter().filter(|a| a.path().is_ident("input")) {
        let wrong = |at: Span| {
            syn::Error::new(
                at,
                "`input` takes one of path, query and header, with a name if it is not that of the field: header = \"X-Tenant\"",
            )
        };
        let meta: Meta = attr.parse_args().map_err(|_| wrong(attr.span()))?;
        let source = Source::ALL
            .into_iter()
            .find(|s| meta.path().is_ident(s.name()))
            .ok_or_else(|| wrong(meta.span()))?;
        let given: Option<LitStr> = match &meta {
            Meta::Path(_) => None,
            Meta::NameValue(pair) => {
                Some(string(&pair.value).ok_or_else(|| wrong(pair.value.span()))?)
            }
            Meta::List(_) => return Err(wrong(meta.span())),
        };
        if found.is_some() {
            return Err(syn::Error::new(
                attr.span(),
                "a field comes from one place only",
            ));
        }
        let ident = field.ident.as_ref().expect("a named field").unraw();
        let serde = SerdeField::of(&field.attrs)?;
        if serde.flatten {
            return Err(syn::Error::new(
                attr.span(),
                "a flattened field is read from the body: write the fields out",
            ));
        }
        let name = match given {
            Some(name) if name.value().is_empty() => return Err(wrong(name.span())),
            Some(name) => name.value(),
            None => match (serde.rename, source) {
                (Some(name), _) => name,
                (None, Source::Header) => ident.to_string().replace('_', "-"),
                (None, _) => names.rename(&ident.to_string()),
            },
        };
        found = Some(From {
            source,
            name,
            at: attr.span(),
        });
    }
    Ok(found)
}
