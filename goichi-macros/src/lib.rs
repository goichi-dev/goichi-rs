//! The derive macros `Validate` and `Input` of goichi. Use them as `goichi::Validate` and `goichi::Input`.

mod case;
mod input;

use case::Case;
use proc_macro2::{Span, TokenStream};
use quote::{ToTokens, quote, quote_spanned};
use syn::ext::IdentExt;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{
    Attribute, Data, DeriveInput, Expr, ExprArray, ExprLit, ExprUnary, Field, Fields, GenericParam,
    Lit, LitStr, Meta, Token, UnOp, parse_macro_input,
};

/// Implements `goichi::Validate` for a struct from the rules on its fields.
///
/// ```ignore
/// #[derive(serde::Deserialize, goichi::Validate)]
/// struct NewOrder {
///     #[validate(required, max = 100)]
///     customer: String,
///     #[validate(min = 1, max = 99)]
///     quantity: i64,
///     #[validate(one_of = ["web", "app"])]
///     channel: String,
/// }
/// ```
///
/// The rules are listed at `goichi::validate`. A rule that does not exist, or one that makes
/// no sense for the type of its field, does not compile.
#[proc_macro_derive(Validate, attributes(validate))]
pub fn derive_validate(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand(&input)
        .unwrap_or_else(|err| err.to_compile_error())
        .into()
}

/// Implements `goichi::Input` for a struct, which a handler then gets as its second argument.
///
/// ```ignore
/// #[derive(goichi::Input, goichi::Validate)]
/// struct ChangeOrder {
///     #[input(path)]
///     id: u64,
///     #[input(query)]
///     notify: Option<bool>,
///     #[input(header = "X-Tenant")]
///     tenant: String,
///     #[validate(min = 1, max = 99)]
///     quantity: i64,
/// }
/// ```
///
/// A field without `input` comes from the body. See `goichi::Input`.
#[proc_macro_derive(Input, attributes(input, validate, serde, schemars))]
pub fn derive_input(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    input::expand(&input)
        .unwrap_or_else(|err| err.to_compile_error())
        .into()
}

enum Rule {
    Required,
    OmitEmpty,
    Text(&'static str),
    Limit(&'static str, Limit),
    OneOf(Vec<Expr>, bool),
}

struct Limit {
    value: TokenStream,
    text: String,
}

fn expand(input: &DeriveInput) -> syn::Result<TokenStream> {
    let Data::Struct(data) = &input.data else {
        return Err(syn::Error::new(
            input.ident.span(),
            "Validate can be derived for a struct with named fields only: implement goichi::Validate for others",
        ));
    };
    let Fields::Named(fields) = &data.fields else {
        return Err(syn::Error::new(
            input.ident.span(),
            "Validate can be derived for a struct with named fields only: implement goichi::Validate for others",
        ));
    };
    for param in &input.generics.params {
        if let GenericParam::Type(t) = param {
            return Err(syn::Error::new(
                t.span(),
                "Validate cannot tell whether a generic type has rules of its own: implement goichi::Validate for this struct",
            ));
        }
    }
    for attr in &input.attrs {
        if attr.path().is_ident("validate") {
            return Err(syn::Error::new(attr.span(), "rules belong to the fields"));
        }
    }
    let names = Names::of(&input.attrs)?;
    let mut checks = Vec::new();
    let mut known = Vec::new();
    for field in &fields.named {
        let from = input::source_of(field, &names)?;
        checks.push(check(field, &names, from.as_ref())?);
        known.push(facts(field, &names, from.as_ref())?);
    }
    let name = &input.ident;
    let (generics, types, bounds) = input.generics.split_for_impl();
    Ok(quote! {
        #[automatically_derived]
        impl #generics ::goichi::validate::Validate for #name #types #bounds {
            fn check(&self, checker: &mut ::goichi::validate::Checker) {
                #[allow(unused_imports)]
                use ::goichi::validate::__private::{NoRules as _, Rules as _};
                #(#checks)*
            }
        }

        #[automatically_derived]
        impl #generics ::goichi::__private::Describe for #name #types #bounds {
            fn describe(describer: &mut ::goichi::__private::Describer<'_>) {
                #[allow(unused_imports)]
                use ::goichi::__private::{NoFacts as _, Facts as _};
                describer.object(::core::any::type_name::<Self>(), |describer| { #(#known)* });
            }
        }
    })
}

/// Tells the API reference what the rules of a field say.
fn facts(field: &Field, names: &Names, from: Option<&input::From>) -> syn::Result<TokenStream> {
    let ident = field.ident.as_ref().expect("a named field");
    let serde = SerdeField::of(&field.attrs)?;
    let ty = &field.ty;
    let nested = quote! {
        (&::goichi::__private::Type::<#ty>(::core::marker::PhantomData)).describe(describer);
    };
    if serde.flatten {
        return Ok(nested);
    }
    let name = match from {
        Some(from) => from.name.clone(),
        None => serde
            .rename
            .unwrap_or_else(|| names.rename(&ident.unraw().to_string())),
    };
    let defaults = serde.default;
    let known = rules_of(&field.attrs)?.into_iter().map(|(rule, _)| {
        let fact = match rule {
            Rule::Required => quote!(Required {
                optional: <#ty as ::goichi::validate::Empty>::OPTIONAL,
                defaults: #defaults,
            }),
            Rule::OmitEmpty => quote!(OmitEmpty {
                optional: <#ty as ::goichi::validate::Empty>::OPTIONAL,
            }),
            Rule::Text(name) => quote!(Text(#name)),
            Rule::Limit(name, Limit { value, .. }) => quote!(Limit(#name, #value)),
            Rule::OneOf(values, true) => quote!(OneOf(&[#(#values),*])),
            Rule::OneOf(values, false) => quote!(OneOfNumbers(&[#(#values),*])),
        };
        quote!(::goichi::__private::Fact::#fact)
    });
    Ok(quote! {
        describer.field(#name, &[#(#known),*], |describer| { #nested });
    })
}

fn check(field: &Field, names: &Names, from: Option<&input::From>) -> syn::Result<TokenStream> {
    let ident = field.ident.as_ref().expect("a named field");
    let serde = SerdeField::of(&field.attrs)?;
    let rules = rules_of(&field.attrs)?;
    let span = Span::call_site().located_at(field.ty.span());
    let value = quote!(&self.#ident);
    let nested = quote_spanned! {span=>
        (&::goichi::validate::__private::Probe(#value)).nested(checker);
    };
    if serde.flatten {
        if !rules.is_empty() {
            return Err(syn::Error::new(
                ident.span(),
                "a flattened field has no value of its own to check: put the rules on its fields",
            ));
        }
        return Ok(nested);
    }
    let name = match from {
        Some(from) => from.name.clone(),
        None => serde
            .rename
            .unwrap_or_else(|| names.rename(&ident.unraw().to_string())),
    };
    let steps = rules.iter().map(|(rule, at)| {
        let at = Span::call_site().located_at(*at);
        step(rule, at, ident)
    });
    let body = if rules.is_empty() {
        nested
    } else {
        quote! {
            if checker.passes(|checker| { #(#steps)* }) {
                #nested
            }
        }
    };
    Ok(quote! {
        checker.field(#name, |checker| { #body });
    })
}

fn step(rule: &Rule, at: Span, field: &syn::Ident) -> TokenStream {
    let value = quote_spanned!(at=> &self.#field);
    match rule {
        Rule::Required => quote_spanned! {at=>
            if !checker.required(#value) {
                return;
            }
        },
        Rule::OmitEmpty => quote_spanned! {at=>
            if ::goichi::validate::__private::is_empty(#value) {
                return;
            }
        },
        Rule::Text(name) => {
            let method = syn::Ident::new(name, at);
            quote_spanned!(at=> checker.#method(#value);)
        }
        Rule::Limit(name, Limit { value: n, text }) => {
            let method = syn::Ident::new(name, at);
            quote_spanned!(at=> checker.#method(#value, ::goichi::validate::Limit::new(#n, #text));)
        }
        Rule::OneOf(values, true) => quote_spanned!(at=> checker.one_of(#value, &[#(#values),*]);),
        Rule::OneOf(values, false) => {
            quote_spanned!(at=> checker.one_of_numbers(#value, &[#(#values),*]);)
        }
    }
}

fn rules_of(attrs: &[Attribute]) -> syn::Result<Vec<(Rule, Span)>> {
    let mut rules = Vec::new();
    for attr in attrs.iter().filter(|a| a.path().is_ident("validate")) {
        let list = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)?;
        if list.is_empty() {
            return Err(syn::Error::new(attr.span(), "no rules"));
        }
        for meta in &list {
            rules.push((rule(meta)?, meta.span()));
        }
    }
    Ok(rules)
}

fn rule(meta: &Meta) -> syn::Result<Rule> {
    let name = meta
        .path()
        .get_ident()
        .map(ToString::to_string)
        .unwrap_or_default();
    let limit = match name.as_str() {
        "required" => return flag(meta, Rule::Required),
        "omitempty" => return flag(meta, Rule::OmitEmpty),
        "email" => return flag(meta, Rule::Text("email")),
        "numeric" => return flag(meta, Rule::Text("numeric")),
        "alpha" => return flag(meta, Rule::Text("alpha")),
        "alphanum" => return flag(meta, Rule::Text("alphanum")),
        "url" => return flag(meta, Rule::Text("url")),
        "uuid" => return flag(meta, Rule::Text("uuid")),
        "one_of" => return one_of(meta),
        "min" => "min",
        "max" => "max",
        "len" => "len",
        "gt" => "gt",
        "gte" => "gte",
        "lt" => "lt",
        "lte" => "lte",
        _ => {
            return Err(syn::Error::new(
                meta.span(),
                "unknown rule: there are required, omitempty, email, numeric, alpha, alphanum, url, uuid, min, max, len, gt, gte, lt, lte and one_of",
            ));
        }
    };
    let Meta::NameValue(pair) = meta else {
        return Err(syn::Error::new(
            meta.span(),
            format!("{name} needs a number: {name} = 5"),
        ));
    };
    Ok(Rule::Limit(limit, number(&pair.value)?))
}

fn flag(meta: &Meta, rule: Rule) -> syn::Result<Rule> {
    meta.require_path_only().map(|_| rule)
}

fn number(expr: &Expr) -> syn::Result<Limit> {
    let (negative, lit) = match expr {
        Expr::Unary(ExprUnary {
            op: UnOp::Neg(_),
            expr,
            ..
        }) => (true, &**expr),
        other => (false, other),
    };
    let digits = match lit {
        Expr::Lit(ExprLit {
            lit: Lit::Int(n), ..
        }) if n.suffix().is_empty() => n.base10_digits().to_owned(),
        Expr::Lit(ExprLit {
            lit: Lit::Float(n), ..
        }) if n.suffix().is_empty() => n.base10_digits().to_owned(),
        _ => return Err(syn::Error::new(expr.span(), "a number is expected here")),
    };
    let value: f64 = digits
        .parse()
        .map_err(|_| syn::Error::new(expr.span(), "a number is expected here"))?;
    let whole = digits.parse::<i64>().is_ok();
    if !whole && value.fract() == 0.0 && !digits.contains(['.', 'e', 'E']) {
        return Err(syn::Error::new(expr.span(), "this number is too large"));
    }
    let sign = if negative { "-" } else { "" };
    let kind = if whole {
        quote!(::goichi::validate::Number::Whole)
    } else {
        quote!(::goichi::validate::Number::Real)
    };
    let lit = if whole {
        let n: i128 = digits.parse().expect("checked above");
        let n = if negative { -n } else { n };
        quote!(#n)
    } else {
        let n = if negative { -value } else { value };
        quote!(#n)
    };
    Ok(Limit {
        value: quote!(#kind(#lit)),
        text: format!("{sign}{digits}"),
    })
}

fn one_of(meta: &Meta) -> syn::Result<Rule> {
    let wrong = || {
        syn::Error::new(
            meta.span(),
            "one_of needs a list of strings or of whole numbers: one_of = [\"web\", \"app\"]",
        )
    };
    let Meta::NameValue(pair) = meta else {
        return Err(wrong());
    };
    let Expr::Array(ExprArray { elems, .. }) = &pair.value else {
        return Err(wrong());
    };
    let values: Vec<Expr> = elems.iter().cloned().collect();
    if values.is_empty() {
        return Err(wrong());
    }
    if values.iter().all(|e| string(e).is_some()) {
        return Ok(Rule::OneOf(values, true));
    }
    if values.iter().all(is_whole) {
        return Ok(Rule::OneOf(values, false));
    }
    Err(wrong())
}

fn is_whole(expr: &Expr) -> bool {
    match expr {
        Expr::Unary(ExprUnary {
            op: UnOp::Neg(_),
            expr,
            ..
        }) => is_whole(expr),
        Expr::Lit(ExprLit { lit, .. }) => matches!(lit, Lit::Int(_)),
        _ => false,
    }
}

/// The names serde reads the fields of a struct by.
#[derive(Default)]
struct Names(Option<Case>);

impl Names {
    fn of(attrs: &[Attribute]) -> syn::Result<Self> {
        let mut case = None;
        serde_attrs(attrs, |key, value| {
            if key == "rename_all" {
                let value = value.ok_or(())?;
                case = Some(Case::parse(&value.value()).ok_or(())?);
            }
            Ok(())
        })?;
        Ok(Self(case))
    }

    fn rename(&self, field: &str) -> String {
        match &self.0 {
            Some(case) => case.apply(field),
            None => field.to_owned(),
        }
    }
}

#[derive(Default)]
struct SerdeField {
    rename: Option<String>,
    flatten: bool,
    /// A default of its own, which may pass `required`.
    default: bool,
}

impl SerdeField {
    fn of(attrs: &[Attribute]) -> syn::Result<Self> {
        let mut out = Self::default();
        serde_attrs(attrs, |key, value| {
            match key {
                "rename" => out.rename = Some(value.ok_or(())?.value()),
                "flatten" => out.flatten = true,
                "default" => out.default = value.is_some(),
                _ => {}
            }
            Ok(())
        })?;
        Ok(out)
    }
}

/// Calls `each` with every `key` and `key = "value"` of the `#[serde(..)]` attributes. Of
/// `rename(serialize = "a", deserialize = "b")` it passes on the name for reading. What serde
/// itself has to refuse is left to serde.
fn serde_attrs(
    attrs: &[Attribute],
    mut each: impl FnMut(&str, Option<LitStr>) -> Result<(), ()>,
) -> syn::Result<()> {
    for attr in attrs.iter().filter(|a| a.path().is_ident("serde")) {
        let Ok(list) = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) else {
            continue;
        };
        for meta in &list {
            let Some(key) = meta.path().get_ident().map(ToString::to_string) else {
                continue;
            };
            let value = match meta {
                Meta::Path(_) => None,
                Meta::NameValue(pair) => string(&pair.value),
                Meta::List(inner) => {
                    let Ok(inner) =
                        inner.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    else {
                        continue;
                    };
                    let read = inner.iter().find_map(|m| match m {
                        Meta::NameValue(p) if p.path.is_ident("deserialize") => string(&p.value),
                        _ => None,
                    });
                    if read.is_none() {
                        continue;
                    }
                    read
                }
            };
            each(&key, value).map_err(|()| {
                syn::Error::new(
                    meta.span(),
                    format!("Validate does not understand `{}`", meta.to_token_stream()),
                )
            })?;
        }
    }
    Ok(())
}

fn string(expr: &Expr) -> Option<LitStr> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) => Some(s.clone()),
        _ => None,
    }
}
