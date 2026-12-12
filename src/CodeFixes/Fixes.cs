using System.Collections.Immutable;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CodeActions;
using Microsoft.CodeAnalysis.CodeFixes;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Simplification;
using Microsoft.CodeAnalysis.CodeActions;

namespace Vektor.CodeFixes
{
    internal static class Util
    {
        public static ExpressionSyntax Qualified(string name) =>
            SyntaxFactory.ParseExpression(name).WithAdditionalAnnotations(Simplifier.AddImportsAnnotation, Simplifier.Annotation);

        public static async Task<Document> Finish(Document d, CancellationToken ct)
        {
            d = await Microsoft.CodeAnalysis.Editing.ImportAdder.AddImportsAsync(d, Simplifier.AddImportsAnnotation, null, ct).ConfigureAwait(false);
            d = await Simplifier.ReduceAsync(d, Simplifier.Annotation, null, ct).ConfigureAwait(false);
            return d;
        }

        public static async Task<SyntaxNode?> Root(Document d, CancellationToken ct) => await d.GetSyntaxRootAsync(ct).ConfigureAwait(false);
    }

    /// <summary>SEC001: add [Authorize] or [AllowAnonymous] to the action.</summary>
    [ExportCodeFixProvider(LanguageNames.CSharp, Name = nameof(MissingAuthorizationCodeFix)), System.Composition.Shared]
    public sealed class MissingAuthorizationCodeFix : CodeFixProvider
    {
        public override ImmutableArray<string> FixableDiagnosticIds => ImmutableArray.Create("SEC001");
        public override FixAllProvider GetFixAllProvider() => WellKnownFixAllProviders.BatchFixer;

        public override async Task RegisterCodeFixesAsync(CodeFixContext context)
        {
            var root = await Util.Root(context.Document, context.CancellationToken).ConfigureAwait(false);
            var token = root?.FindToken(context.Span.Start).Parent;
            var method = token?.AncestorsAndSelf().OfType<MethodDeclarationSyntax>().FirstOrDefault();
            var mapCall = token?.AncestorsAndSelf().OfType<InvocationExpressionSyntax>().FirstOrDefault();
            if (mapCall != null && (method == null || mapCall.Span.Contains(context.Span) && method.Identifier.Span != context.Span))
            {
                RegisterMinimal(context, mapCall, "Add .RequireAuthorization()", "RequireAuthorization");
                RegisterMinimal(context, mapCall, "Add .AllowAnonymous() (explicitly public)", "AllowAnonymous");
                return;
            }
            if (method == null) return;
            Register(context, method, "Add [Authorize]", "Authorize");
            Register(context, method, "Add [AllowAnonymous] (explicitly public)", "AllowAnonymous");
        }

        private static void RegisterMinimal(CodeFixContext ctx, InvocationExpressionSyntax call, string title, string name) =>
            ctx.RegisterCodeFix(CodeAction.Create(title, async ct =>
            {
                var root = (await Util.Root(ctx.Document, ct).ConfigureAwait(false))!;
                var chained = SyntaxFactory.InvocationExpression(
                    SyntaxFactory.MemberAccessExpression(SyntaxKind.SimpleMemberAccessExpression, call.WithoutTrivia(), SyntaxFactory.IdentifierName(name)))
                    .WithTriviaFrom(call);
                return ctx.Document.WithSyntaxRoot(root.ReplaceNode(call, chained));
            }, title), ctx.Diagnostics);

        private static void Register(CodeFixContext ctx, MethodDeclarationSyntax method, string title, string attr) =>
            ctx.RegisterCodeFix(CodeAction.Create(title, async ct =>
            {
                var root = (await Util.Root(ctx.Document, ct).ConfigureAwait(false))!;
                var name = SyntaxFactory.ParseName("Microsoft.AspNetCore.Authorization." + attr)
                    .WithAdditionalAnnotations(Simplifier.AddImportsAnnotation, Simplifier.Annotation);
                var list = SyntaxFactory.AttributeList(SyntaxFactory.SingletonSeparatedList(SyntaxFactory.Attribute(name)))
                    .WithTrailingTrivia(SyntaxFactory.ElasticCarriageReturnLineFeed);
                var updated = method.WithAttributeLists(method.AttributeLists.Add(list));
                return await Util.Finish(ctx.Document.WithSyntaxRoot(root.ReplaceNode(method, updated)), ct);
            }, title), ctx.Diagnostics);
    }

    /// <summary>SEC002: set TypeNameHandling to None.</summary>
    [ExportCodeFixProvider(LanguageNames.CSharp, Name = nameof(InsecureTypeNameHandlingCodeFix)), System.Composition.Shared]
    public sealed class InsecureTypeNameHandlingCodeFix : CodeFixProvider
    {
        public override ImmutableArray<string> FixableDiagnosticIds => ImmutableArray.Create("SEC002");
        public override FixAllProvider GetFixAllProvider() => WellKnownFixAllProviders.BatchFixer;

        public override async Task RegisterCodeFixesAsync(CodeFixContext context)
        {
            var root = await Util.Root(context.Document, context.CancellationToken).ConfigureAwait(false);
            var assignment = root?.FindNode(context.Span).AncestorsAndSelf().OfType<AssignmentExpressionSyntax>().FirstOrDefault();
            if (assignment == null) return;
            context.RegisterCodeFix(CodeAction.Create("Use TypeNameHandling.None", async ct =>
            {
                var r = (await Util.Root(context.Document, ct).ConfigureAwait(false))!;
                var none = Util.Qualified("Newtonsoft.Json.TypeNameHandling.None").WithTriviaFrom(assignment.Right);
                return await Util.Finish(context.Document.WithSyntaxRoot(r.ReplaceNode(assignment.Right, none)), ct);
            }, "UseNone"), context.Diagnostics);
        }
    }

    /// <summary>SEC003: FromSqlRaw(interpolated) -> FromSqlInterpolated, etc. (EF Core parameterizes these).</summary>
    [ExportCodeFixProvider(LanguageNames.CSharp, Name = nameof(SqlInjectionCodeFix)), System.Composition.Shared]
    public sealed class SqlInjectionCodeFix : CodeFixProvider
    {
        private static readonly ImmutableDictionary<string, string> Map = ImmutableDictionary<string, string>.Empty
            .Add("FromSqlRaw", "FromSqlInterpolated")
            .Add("ExecuteSqlRaw", "ExecuteSqlInterpolated")
            .Add("ExecuteSqlRawAsync", "ExecuteSqlInterpolatedAsync");

        public override ImmutableArray<string> FixableDiagnosticIds => ImmutableArray.Create("SEC003");
        public override FixAllProvider GetFixAllProvider() => WellKnownFixAllProviders.BatchFixer;

        public override async Task RegisterCodeFixesAsync(CodeFixContext context)
        {
            var root = await Util.Root(context.Document, context.CancellationToken).ConfigureAwait(false);
            var arg = root?.FindNode(context.Span).AncestorsAndSelf().OfType<ArgumentSyntax>().FirstOrDefault();
            if (!(arg?.Expression is InterpolatedStringExpressionSyntax)) return; // concatenation: no safe automatic fix
            var invocation = arg.Ancestors().OfType<InvocationExpressionSyntax>().FirstOrDefault();
            if (invocation == null) return;

            SimpleNameSyntax? name = (invocation.Expression as MemberAccessExpressionSyntax)?.Name
                                     ?? invocation.Expression as SimpleNameSyntax;
            if (name == null || !Map.TryGetValue(name.Identifier.Text, out var replacement)) return;

            context.RegisterCodeFix(CodeAction.Create($"Use {replacement} (parameterized)", async ct =>
            {
                var r = (await Util.Root(context.Document, ct).ConfigureAwait(false))!;
                var newName = name.WithIdentifier(SyntaxFactory.Identifier(replacement).WithTriviaFrom(name.Identifier));
                return await Util.Finish(context.Document.WithSyntaxRoot(r.ReplaceNode(name, newName)), ct);
            }, "UseInterpolated"), context.Diagnostics);
        }
    }

    /// <summary>SEC004: new Random().Next(a, b) -> RandomNumberGenerator.GetInt32(a, b).</summary>
    [ExportCodeFixProvider(LanguageNames.CSharp, Name = nameof(WeakRandomCodeFix)), System.Composition.Shared]
    public sealed class WeakRandomCodeFix : CodeFixProvider
    {
        public override ImmutableArray<string> FixableDiagnosticIds => ImmutableArray.Create("SEC004");
        public override FixAllProvider GetFixAllProvider() => WellKnownFixAllProviders.BatchFixer;

        public override async Task RegisterCodeFixesAsync(CodeFixContext context)
        {
            var root = await Util.Root(context.Document, context.CancellationToken).ConfigureAwait(false);
            var creation = root?.FindNode(context.Span).AncestorsAndSelf().OfType<ObjectCreationExpressionSyntax>().FirstOrDefault();
            var access = creation?.Parent as MemberAccessExpressionSyntax;
            var call = access?.Parent as InvocationExpressionSyntax;
            if (creation == null || access == null || call == null || access.Name.Identifier.Text != "Next") return;
            var args = call.ArgumentList.Arguments;
            if (args.Count == 0 || args.Count > 2) return;

            context.RegisterCodeFix(CodeAction.Create("Use RandomNumberGenerator.GetInt32", async ct =>
            {
                var r = (await Util.Root(context.Document, ct).ConfigureAwait(false))!;
                var target = Util.Qualified("System.Security.Cryptography.RandomNumberGenerator.GetInt32");
                var replacement = SyntaxFactory.InvocationExpression(target, call.ArgumentList).WithTriviaFrom(call);
                return await Util.Finish(context.Document.WithSyntaxRoot(r.ReplaceNode(call, replacement)), ct);
            }, "UseRng"), context.Diagnostics);
        }
    }

    /// <summary>SEC005: replace the literal with an environment lookup named after the symbol.</summary>
    [ExportCodeFixProvider(LanguageNames.CSharp, Name = nameof(HardcodedSecretCodeFix)), System.Composition.Shared]
    public sealed class HardcodedSecretCodeFix : CodeFixProvider
    {
        public override ImmutableArray<string> FixableDiagnosticIds => ImmutableArray.Create("SEC005");
        public override FixAllProvider GetFixAllProvider() => WellKnownFixAllProviders.BatchFixer;

        public override async Task RegisterCodeFixesAsync(CodeFixContext context)
        {
            var root = await Util.Root(context.Document, context.CancellationToken).ConfigureAwait(false);
            var literal = root?.FindNode(context.Span) as LiteralExpressionSyntax;
            if (literal == null) return;
            var envName = EnvName(literal);

            context.RegisterCodeFix(CodeAction.Create($"Read from environment variable {envName}", async ct =>
            {
                var r = (await Util.Root(context.Document, ct).ConfigureAwait(false))!;
                var call = Util.Qualified($"System.Environment.GetEnvironmentVariable(\"{envName}\") ?? string.Empty")
                    .WithTriviaFrom(literal);
                return await Util.Finish(context.Document.WithSyntaxRoot(r.ReplaceNode(literal, call)), ct);
            }, "UseEnv"), context.Diagnostics);
        }

        private static string EnvName(SyntaxNode literal)
        {
            string? id = null;
            foreach (var a in literal.Ancestors())
            {
                if (a is VariableDeclaratorSyntax v) { id = v.Identifier.Text; break; }
                if (a is PropertyDeclarationSyntax p) { id = p.Identifier.Text; break; }
                if (a is AssignmentExpressionSyntax asg) { id = (asg.Left as MemberAccessExpressionSyntax)?.Name.Identifier.Text ?? (asg.Left as IdentifierNameSyntax)?.Identifier.Text; break; }
                if (a is StatementSyntax || a is MemberDeclarationSyntax) break;
            }
            if (string.IsNullOrEmpty(id)) return "APP_SECRET";
            var sb = new System.Text.StringBuilder();
            for (int i = 0; i < id!.Length; i++)
            {
                if (char.IsUpper(id[i]) && i > 0 && !char.IsUpper(id[i - 1])) sb.Append('_');
                sb.Append(char.ToUpperInvariant(id[i]));
            }
            return sb.ToString().Trim('_');
        }
    }
}
