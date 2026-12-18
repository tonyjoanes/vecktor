// Minimal stand-ins for the ASP.NET Core types the SEC001 analyzers look at, so cases need no NuGet packages.
namespace Microsoft.AspNetCore.Mvc
{
    public class ControllerBase { }
    public abstract class Controller : ControllerBase { }
    public abstract class HttpMethodAttribute : System.Attribute { }
    public class HttpGetAttribute : HttpMethodAttribute { public HttpGetAttribute() { } public HttpGetAttribute(string template) { } }
    public class HttpPostAttribute : HttpMethodAttribute { public HttpPostAttribute() { } public HttpPostAttribute(string template) { } }
    public class NonActionAttribute : System.Attribute { }
}

namespace Microsoft.AspNetCore.Authorization
{
    public class AuthorizeAttribute : System.Attribute { public string? Roles { get; set; } }
    public class AllowAnonymousAttribute : System.Attribute { }
}

namespace Microsoft.AspNetCore.Builder
{
    public interface IEndpointRouteBuilder { }
    public interface IEndpointConventionBuilder { }
    public class RouteHandlerBuilder : IEndpointConventionBuilder { }
    public class RouteGroupBuilder : IEndpointRouteBuilder, IEndpointConventionBuilder { }

    public static class EndpointRouteBuilderExtensions
    {
        public static RouteHandlerBuilder MapGet(this IEndpointRouteBuilder b, string pattern, System.Delegate handler) => new RouteHandlerBuilder();
        public static RouteHandlerBuilder MapPost(this IEndpointRouteBuilder b, string pattern, System.Delegate handler) => new RouteHandlerBuilder();
        public static RouteHandlerBuilder MapDelete(this IEndpointRouteBuilder b, string pattern, System.Delegate handler) => new RouteHandlerBuilder();
        public static RouteGroupBuilder MapGroup(this IEndpointRouteBuilder b, string prefix) => new RouteGroupBuilder();
    }

    public static class AuthorizationEndpointConventionBuilderExtensions
    {
        public static T RequireAuthorization<T>(this T b) where T : IEndpointConventionBuilder => b;
        public static T AllowAnonymous<T>(this T b) where T : IEndpointConventionBuilder => b;
    }
}
