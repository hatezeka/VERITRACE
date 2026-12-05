using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Compellio.Bcbcti.Controllers;
using Compellio.Bcbcti.Exceptions;
using Compellio.Bcbcti.Models.Documents;
using Compellio.Bcbcti.Models.Stix;
using Compellio.Bcbcti.Models.Taxii;
using Compellio.Bcbcti.Models.Taxii.Requests;
using Compellio.Bcbcti.Options;
using Compellio.Bcbcti.Repositories;
using Compellio.Bcbcti.Services;
using Compellio.Bcbcti.Services.Ingestion;
using Compellio.Bcbcti.Services.Ingestion.Registry;
using Compellio.Bcbcti.Services.RegistryApi;
using Compellio.Bcbcti.Services.RegistryApi.Models;
using Compellio.Bcbcti.Services.Serialization;
using Compellio.Bcbcti.Services.Serialization.Json;
using Compellio.Bcbcti.Services.Serialization.Json.Canonicalization;
using Compellio.Bcbcti.Services.Serialization.Primitives;
using Compellio.Bcbcti.Services.Storage.Exceptions;
using Compellio.Bcbcti.Services.Storage.Json;
using Compellio.Bcbcti.Services.Storage.Models;
using Compellio.Bcbcti.Services.Storage.Providers.FileSystem;
using Compellio.Bcbcti.Services.Taxii;
using Compellio.Bcbcti.Services.Taxii.Exceptions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

var options = new JsonSerializerOptions();
JsonSerializerConfigurations.Storage(options);
var completion = DateTime.Parse("2026-12-03T18:49:24.2954345Z", null, DateTimeStyles.RoundtripKind);
var collectionId = Guid.Parse("1e9a75e0-0a6b-412f-a445-fb050f3523b7");

if (args is ["recover", var target, var planPath])
{
    var plan = JsonSerializer.Deserialize<RecoveryPlan>(await File.ReadAllTextAsync(planPath))!;
    var local = new LocalState(target, options);
    await using var artifact = (await local.Provider.GetObjectAsync(plan.ObjectKey)).Body;
    Check(Convert.ToHexStringLower(await SHA256.HashDataAsync(artifact)) == plan.ArtifactHash,
        "Local artifact failed the independent recovery plan.");
    var stored = (await local.Objects.GetStixObject(plan.ObjectKey)).Body;
    var before = (await local.Receipts.GetReceipt(plan.Receipt)).Body;
    Check(before.ReceiptId == plan.Receipt && before.JournalId == plan.Journal && before.ObjectId == plan.ObjectId &&
        before.ObjectVersion.Raw == plan.StixVersion && before.ObjectKey == plan.ObjectKey &&
        before.Metadata.Version == plan.TarVersion && before.Metadata.RegistryChecksum.Equals(plan.Checksum, StringComparison.OrdinalIgnoreCase) &&
        before.CompletedAt?.ToString("O") == plan.CompletedAt && stored.Id == plan.ObjectId,
        "Snapshot receipt or STIX binding conflicts with verified recovery plan.");
    using var client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
    {
        BaseAddress = new Uri("http://127.0.0.1:26060/"), Timeout = TimeSpan.FromSeconds(12),
    };
    var registry = new ReadOnlyRegistry((guid, ct) => new RegistryApiClient(client, options).GetTar(guid, ct));
    var response = await registry.GetTar(plan.Receipt);
    var receipt = response.Receipt;
    Check(receipt.ReceiptId == plan.Receipt && receipt.Id == plan.TarId && receipt.Version == plan.TarVersion &&
        receipt.Checksum.Equals(plan.Checksum, StringComparison.OrdinalIgnoreCase), "Live Registry disagrees with chain proof plan.");
    var result = await local.Service(registry).ReconcileRegistryResponse(response);
    Check(result is StixReconciliationResult.SuccessResolution or StixReconciliationResult.SkipResolution,
        "Reconciliation did not complete.");
    var persisted = (await local.Registrations.GetObjectRegistration(plan.ObjectId)).Body;
    var manifest = (await local.Manifests.GetManifestEntry(persisted.History.Single().ManifestKey)).Body;
    var status = await new StatusService(local.Journals, local.Receipts).BuildStatusResource(plan.Journal);
    Check(manifest.RegistrationMetadata.TarId == plan.TarId && manifest.ReceiptId == plan.Receipt &&
        manifest.ObjectKey == plan.ObjectKey && manifest.ObjectVersion.Raw == plan.StixVersion &&
        manifest.CompletedAt.ToString("O") == plan.CompletedAt && persisted.TarId == plan.TarId &&
        status.Status == StatusValue.Complete && status.SuccessCount == 1 &&
        await local.Operations.FindRegistryOperation(plan.ObjectId) is null, "Persistent recovery binding is incomplete.");
    Console.WriteLine(JsonSerializer.Serialize(new { outcome = result.GetType().Name, registry.Reads, receipt.ReceiptId,
        plan.TarId, plan.TarVersion, plan.CompletedAt, manifest.ObjectId, version = manifest.ObjectVersion.Raw,
        manifest.ObjectKey, status.SuccessCount }));
    return 0;
}

if (args is not ["test", _])
    throw new ArgumentException("Expected test <isolated-root> or recover <verified-local-state> <plan>.");
var testRoot = Path.GetFullPath(args[1]);
Directory.CreateDirectory(testRoot);
var results = new List<object>();
var failures = 0;

async Task Case(string name, Func<string, Task> body)
{
    var path = Path.Combine(testRoot, Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(path);
    try { await body(path); results.Add(new { name, status = "PASS" }); }
    catch (Exception e) { failures++; results.Add(new { name, status = "FAIL", error = e.GetType().Name, e.Message }); }
}

ManifestEntry Entry(Guid receipt, DateTime date, int version) => new()
{
    ObjectId = "indicator--4a626fc7-a27d-4b63-a944-d67724caa964", ObjectKey = "objects/example.json",
    ObjectVersion = new StixTimestamp($"2026-12-02T12:00:00.000000{version}Z"), CompletedAt = date, ReceiptId = receipt,
    RegistrationMetadata = new RegistrationMetadata { TarId = "urn:tar:isolated-test", Version = version, RegistryChecksum = "fixture" },
};

await Case("Original timestamp filename fails on Windows", async root =>
{
    var filename = $"{completion:O}--{Guid.Empty}.json";
    await Expect<IOException>(() => File.WriteAllTextAsync(Path.Combine(root, filename), "{}"));
});
await Case("Windows safe manifest filename and retrieval", async root =>
{
    var state = new LocalState(root, options);
    var item = Entry(Guid.NewGuid(), completion, 1);
    var key = await state.Manifests.PutManifestEntry(item);
    var file = Directory.EnumerateFiles(root, "*.json", SearchOption.AllDirectories).Single();
    Check(!Path.GetFileName(file).Contains(':') && key.Contains($"{completion:O}") &&
        (await state.Manifests.GetManifestEntry(key)).Body.ReceiptId == item.ReceiptId, "Filename or logical key mismatch.");
});
await Case("Object versions, ticks and same-instant receipt collisions", async root =>
{
    var state = new LocalState(root, options);
    var versions = new[] { Entry(Guid.NewGuid(), completion, 1), Entry(Guid.NewGuid(), completion, 2),
                           Entry(Guid.NewGuid(), completion.AddTicks(1), 3) };
    var keys = new List<string>();
    foreach (var item in versions) keys.Add(await state.Manifests.PutManifestEntry(item));
    Check(keys.Distinct(StringComparer.Ordinal).Count() == 3 &&
        Directory.EnumerateFiles(root, "*.json", SearchOption.AllDirectories).Count() == 3, "Version filename collision.");
    var page = await state.Manifests.GetManifestPage(4);
    Check(page.Items.Count == 3, "Manifest list lost versions.");
    foreach (var item in versions)
    {
        var found = (await state.Manifests.GetManifestEntry(item.CompletedAt, item.ReceiptId)).Body;
        Check(found.CompletedAt.Ticks == item.CompletedAt.Ticks && found.ObjectVersion == item.ObjectVersion &&
            found.ObjectId == item.ObjectId && found.RegistrationMetadata.Version == item.RegistrationMetadata.Version,
            "Timestamp precision or object version was lost.");
    }
});
await Case("Filesystem guard rejects dot segments and Windows reserved names", async root =>
{
    var store = new LocalState(root, options).Provider;
    foreach (var key in new[] { "manifest/../entry.json", "manifest/./entry.json", "objects/NUL.json",
                               "objects/COM¹.json", "objects/bad?.json", "objects/trailing.", "/rooted.json" })
        await Expect<ProviderOperationException>(() => store.GetObjectAsync(key));
    Check(!Directory.EnumerateFileSystemEntries(root).Any(), "Invalid paths altered the isolated store.");
});
await Case("Interrupted local publication preserves existing record", async root =>
{
    var store = new LocalState(root, options).Provider;
    const string key = "objects/preserved.json";
    await store.PutObjectAsync(new PutObjectRequest { ObjectKey = key, InputStream = new MemoryStream("original"u8.ToArray()) });
    await Expect<ProviderOperationException>(() => store.PutObjectAsync(
        new PutObjectRequest { ObjectKey = key, InputStream = new InterruptedCopy() }));
    Check(await File.ReadAllTextAsync(Path.Combine(root, "objects", "preserved.json")) == "original" &&
        Directory.EnumerateFiles(Path.Combine(root, "objects")).Count() == 1, "Partial write changed the visible record.");
});

async Task<(LocalState State, RegistryResponse Response, RegistrationReceipt Receipt)> Seed(string root)
{
    var state = new LocalState(root, options);
    var stix = new StixObjectResource("indicator", $"indicator--{Guid.NewGuid()}")
    {
        Created = new StixTimestamp("2026-12-02T12:00:00.0000001Z"),
        Modified = new StixTimestamp("2026-12-02T12:00:00.0000002Z"),
    };
    var stored = await state.Objects.StoreStixObject(stix);
    var factory = new RegistrationPayloadFactory();
    var payload = JsonSerializer.SerializeToElement(factory.BuildRegistrationPayload(stored.Metadata).Payload, options);
    var simulated = new RegistryResponse
    {
        SentAt = completion.AddSeconds(-5), CompletedAt = completion,
        Receipt = new TarReceipt
        {
            ReceiptId = Guid.NewGuid(), Id = "urn:tar:isolated-test", Version = 1, Data = payload,
            Checksum = Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(payload.GetRawText()))),
        },
    };
    var op = factory.BuildRegistryOperation(collectionId, Guid.NewGuid(), completion.AddMinutes(-90), stix, RegistryOperationType.Create)
                    .WithObjectKey(stored.Metadata.ObjectKey).WithReceipt(simulated.Receipt.ReceiptId);
    await state.Operations.CreateRegistryOperation(op);
    var receipt = factory.BuildRegistrationReceipt(op, simulated, stored.Metadata, stix)
                         .AsCompleted(completion, simulated.Receipt.Id);
    receipt.ConfirmedTarId = null;
    await state.Receipts.StoreReceipt(receipt);
    await state.Journals.PutJournalEntry(new JournalEntry
    {
        Id = receipt.JournalId, CollectionId = collectionId, RequestTimestamp = receipt.SubmittedAt,
        Objects = [new JournalEntry.Object { ObjectId = stix.Id, ObjectVersion = receipt.ObjectVersion,
            ObjectKey = receipt.ObjectKey, ReceiptId = receipt.ReceiptId }],
    });
    return (state, simulated, receipt);
}

await Case("Post-confirmation storage failure keeps receipt pending and artifact intact", async root =>
{
    var (state, response, receipt) = await Seed(root);
    var blocker = Path.Combine(root, "manifest");
    await File.WriteAllTextAsync(blocker, "isolated test failure");
    var reader = new ReadOnlyRegistry((_, _) => Task.FromResult(response));
    var service = state.Service(reader);
    await Expect<ProviderOperationException>(() => service.ReconcileRegistryResponse(response));
    var pending = await new StatusService(state.Journals, state.Receipts).BuildStatusResource(receipt.JournalId);
    Check(pending.Status == StatusValue.Pending && pending.SuccessCount == 0 && pending.FailureCount == 0 &&
        pending.Pendings?.Single().ReceiptId == receipt.ReceiptId &&
        pending.Pendings!.Single().Message == "Registry confirmed. Local persistence pending." &&
        await state.Operations.FindRegistryOperation(receipt.ObjectId) is not null &&
        (await state.Objects.GetStixObject(receipt.ObjectKey)).Body.Id == receipt.ObjectId, "Unreconciled state was hidden or lost.");
    File.Delete(blocker);
    var recovery = await service.ReconcileRegistryResponse(response);
    Check(recovery is StixReconciliationResult.SuccessResolution &&
        (await new StatusService(state.Journals, state.Receipts).BuildStatusResource(receipt.JournalId)).SuccessCount == 1,
        "Status did not complete after durable persistence.");
});
await Case("Aged receipt reconciliation and duplicate recovery", async root =>
{
    var (state, response, receipt) = await Seed(root);
    var reader = new ReadOnlyRegistry((_, _) => Task.FromResult(response));
    var service = state.Service(reader);
    var pending = (await state.Operations.FindRegistryOperation(receipt.ObjectId))!;
    Check(await service.ReconcileOperation(pending.Metadata) is StixReconciliationResult.SuccessResolution &&
        reader.Reads == 1, "A confirmed stale operation was abandoned.");
    var saved = Directory.EnumerateFiles(root, "*.json", SearchOption.AllDirectories)
        .ToDictionary(file => file, file => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file))));
    Check(await service.ReconcileRegistryResponse(response) is StixReconciliationResult.SkipResolution &&
        Directory.EnumerateFiles(root, "*.json", SearchOption.AllDirectories).All(file =>
            saved[file] == Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file)))) &&
        (await state.Manifests.GetManifestPage(5)).Items.Count == 1, "Duplicate recovery changed state.");
});
await Case("Conflicting association is rejected and retained", async root =>
{
    var (state, response, receipt) = await Seed(root);
    var occupied = ObjectRegistration.Create(collectionId, receipt.ObjectId, "urn:tar:other-synthetic",
        new ObjectRegistration.Version { ReceiptId = Guid.NewGuid(), TarVersion = 1, ObjectKey = receipt.ObjectKey,
                                        ObjectVersion = receipt.ObjectVersion, ManifestKey = "fixture", CompletedAt = completion });
    await state.Registrations.CreateObjectRegistration(occupied);
    await Expect<InvalidDataException>(() => state.Service(new ReadOnlyRegistry((_, _) => Task.FromResult(response)))
        .ReconcileRegistryResponse(response));
    Check((await state.Registrations.GetObjectRegistration(receipt.ObjectId)).Body.TarId == occupied.TarId &&
        !(await state.Manifests.GetManifestPage(5)).Items.Any(), "Conflict overwrote protected state.");
});
await Case("Object and artifact controllers return verified persisted content", async root =>
{
    var (state, response, receipt) = await Seed(root);
    await state.Service(new ReadOnlyRegistry((_, _) => Task.FromResult(response))).ReconcileRegistryResponse(response);
    var objectView = await new ObjectController(Collections()).Get(collectionId.ToString(), receipt.ObjectId,
        new FilteringParameters(), state.Registrations, state.Manifests, state.Objects, CancellationToken.None);
    Check((objectView.Result as OkObjectResult)?.Value is EnvelopeResource envelope &&
        envelope.Objects.Single().Id == receipt.ObjectId, "Recovered STIX object was not returned.");
    var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
    {
        ["BCBCTI:Storage:FileSystem:ServeLoopbackArtifacts"] = "true", ["BCBCTI:Storage:Provider"] = "FileSystem",
    }).Build();
    var context = new DefaultHttpContext();
    context.Connection.RemoteIpAddress = IPAddress.Loopback;
    var controller = new ArtifactController(state.Provider, config) { ControllerContext = new ControllerContext { HttpContext = context } };
    var digest = Path.GetFileNameWithoutExtension(receipt.ObjectKey);
    var file = (FileStreamResult)await controller.Get(digest, CancellationToken.None);
    await using var body = file.FileStream;
    var mime = System.Net.Http.Headers.MediaTypeHeaderValue.Parse(file.ContentType);
    Check(mime.MediaType == "application/stix+json" &&
        mime.Parameters.Single(x => x.Name == "version").Value == "2.1", $"Artifact media type differed: {file.ContentType}");
    Check(Base64Url.EncodeToString(await SHA256.HashDataAsync(body)) == digest, "Artifact digest differed.");
    context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.10");
    Check(await controller.Get(digest, CancellationToken.None) is NotFoundResult, "Non-loopback access was permitted.");
});
await Case("Nonexistent collection yields sanitized TAXII 404", async root =>
{
    var controller = new CollectionController(Collections());
    CollectionNotFoundException? missing = null;
    try { controller.Get(Guid.NewGuid().ToString()); }
    catch (CollectionNotFoundException e) { missing = e; }
    Check(missing is not null, "Unknown collection did not produce the scoped exception.");
    var context = new DefaultHttpContext();
    await using var body = new MemoryStream();
    context.Response.Body = body;
    await new TaxiiExceptionHandler().TryHandleAsync(context, missing!, CancellationToken.None);
    using var payload = JsonDocument.Parse(body.ToArray());
    Check(context.Response.StatusCode == 404 && context.Response.ContentType == "application/taxii+json;version=2.1" &&
        payload.RootElement.GetProperty("http_status").GetString() == "404" &&
        payload.RootElement.EnumerateObject().Count() == 2, "Unexpected collection error shape.");
});

Console.WriteLine(JsonSerializer.Serialize(new { executed = results.Count, passed = results.Count - failures,
    failed = failures, isolatedTestDoubles = true, cases = results }));
return failures == 0 ? 0 : 1;

CollectionsManager Collections() => new(Options.Create(new CollectionsOptions
{
    Collections = [new CollectionOptions { Id = collectionId, Title = "Isolated lab", Alias = "default" }],
}));

static void Check(bool condition, string reason)
{
    if (!condition) throw new InvalidOperationException(reason);
}

static async Task Expect<T>(Func<Task> callback) where T : Exception
{
    try { await callback(); }
    catch (T) { return; }
    throw new InvalidOperationException($"Expected {typeof(T).Name}.");
}

internal sealed record RecoveryPlan(Guid Receipt, Guid Journal, string TarId, int TarVersion, string Checksum,
    string ObjectId, string StixVersion, string CompletedAt, string ObjectKey, string ArtifactHash);

internal sealed class LocalState
{
    public FileSystemObjectStore Provider { get; }
    public ManifestRepository Manifests { get; }
    public StixObjectRepository Objects { get; }
    public ObjectRegistrationRepository Registrations { get; }
    public RegistryOperationRepository Operations { get; }
    public RegistrationReceiptsRepository Receipts { get; }
    public JournalRepository Journals { get; }

    public LocalState(string root, JsonSerializerOptions options)
    {
        Provider = new FileSystemObjectStore(new FileSystemObjectStoreOptions
        {
            BasePath = root, PublicBaseUrl = "http://127.0.0.1:18080/",
        });
        var serializer = new JsonSystemSerializer(options);
        var store = new JsonObjectStore(Provider, serializer);
        Manifests = new ManifestRepository(store, Provider);
        Objects = new StixObjectRepository(new JsonObjectStore(Provider, new CanonicalJsonSerializer(serializer)));
        Registrations = new ObjectRegistrationRepository(store);
        Operations = new RegistryOperationRepository(store);
        Receipts = new RegistrationReceiptsRepository(store);
        Journals = new JournalRepository(store);
    }

    public StixReconciliationService Service(IRegistryApiClient registry) => new(NullLogger<StixReconciliationService>.Instance,
        Options.Create(new IngestionOptions { PendingOperationTimeout = TimeSpan.FromSeconds(1) }),
        Receipts, Registrations, Objects, Operations, Manifests,
        new RegistryOperationsManager(Operations, Receipts, Objects), registry);
}

internal sealed class ReadOnlyRegistry(Func<Guid, CancellationToken, Task<RegistryResponse>> read) : IRegistryApiClient
{
    public int Reads { get; private set; }
    public Task<RegistryResponse> GetTar(Guid receipt, CancellationToken ct = default)
    {
        Reads++;
        return read(receipt, ct);
    }
    public Task<RegistryResponse> GetTar(string tarId, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<RegistryResponse> RegisterTarPayload(TarPayload value, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<RegistryResponse> UpdateTarPayload(string id, TarPayload value, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<RegistryResponse> ValidateCallback() => throw new NotSupportedException();
}

internal sealed class InterruptedCopy : MemoryStream
{
    public override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
    {
        await destination.WriteAsync("partial"u8.ToArray(), cancellationToken);
        throw new IOException("Isolated stream interruption.");
    }
}
