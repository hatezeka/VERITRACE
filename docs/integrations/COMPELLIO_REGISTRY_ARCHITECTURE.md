# Compellio Registry architecture

**VERIFIED_IN_SOURCE.** ASP.NET Core on .NET 8, Asp.Versioning, Swashbuckle and Nethereum. Program binds DCAP values from ASP.NET configuration and environment, maps controllers and enables Swagger, static files and permissive CORS in Development. HTTPS redirection middleware exists. No active authentication pipeline or API-key gate was found in these paths. JWT packages and Swagger annotations alone are insufficient evidence of enforcement. Controller ILogger injection is present. Provision request correlation and sanitized structured observations at the VERITRACE boundary. [Project](https://github.com/compellio/DCAP.Web/blob/341ddd7a9b171c89b0411ce63199cb0b41623379/Compellio.DCAP.Web.csproj#L4-L18) · [Entry point](https://github.com/compellio/DCAP.Web/blob/341ddd7a9b171c89b0411ce63199cb0b41623379/Program.cs#L11-L74)

```mermaid
flowchart LR
    V[VERITRACE gateway] --> C[Versioned TAR controllers]
    C --> M[TAR model and persistence]
    M --> F[(Receipt JSON and CSV index)]
    M --> N[Nethereum wallet client]
    N --> E[Selected chain and TAR contract]
```

The TAR model writes receipt JSON before chain interaction and rewrites the index afterward. Reads parse index lines and payload files. No atomic cross-store commit or compensating mechanism is visible here. Registry writes occur in request processing, while transaction functions await their respective receipt flows. Back up the data mount and chain state as a coordinated checkpoint. [Persistence](https://github.com/compellio/DCAP.Web/blob/341ddd7a9b171c89b0411ce63199cb0b41623379/RestApi/Models/V1/TAR.cs#L19-L108) · [Chain adapter](https://github.com/compellio/DCAP.Web/blob/341ddd7a9b171c89b0411ce63199cb0b41623379/Contracts/TARContract.cs#L57-L227)