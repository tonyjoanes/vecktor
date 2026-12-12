using System;
using System.Linq;
using Microsoft.CodeAnalysis;

namespace Vektor.Analyzers
{
    internal static class AuthAttributes
    {
        private static readonly string[] NameHints = { "Authoriz", "Permission", "Anonymous" };
        private static readonly string[] Interfaces =
            { "IAuthorizeData", "IAllowAnonymous", "IAuthorizationFilter", "IAsyncAuthorizationFilter" };

        /// <summary>
        /// True for [Authorize]/[AllowAnonymous], attributes derived from them, attributes that implement ASP.NET Core's
        /// authorization interfaces, and conventionally named custom ones ([AuthorizeAdmin], [CheckPermission], ...).
        /// </summary>
        public static bool IsAuthorization(INamedTypeSymbol? attribute)
        {
            for (var t = attribute; t != null; t = t.BaseType)
                if (NameHints.Any(h => t.Name.IndexOf(h, StringComparison.Ordinal) >= 0)) return true;
            return attribute != null && attribute.AllInterfaces.Any(i => Interfaces.Contains(i.Name));
        }

        public static bool Has(ISymbol symbol) =>
            symbol.GetAttributes().Any(a => IsAuthorization(a.AttributeClass));
    }
}
