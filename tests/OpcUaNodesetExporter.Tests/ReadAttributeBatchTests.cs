using Opc.Ua;
using OpcUaNodesetExporter.OpcUa;

namespace OpcUaNodesetExporter.Tests;

public class ReadAttributeBatchTests
{
    [Fact]
    public async Task EncodingFailure_SplitsBatchAndPreservesResultOrder()
    {
        var nodes = Enumerable.Range(1, 5)
            .Select(i => new ReadValueId { NodeId = new NodeId((uint)i), AttributeId = Attributes.Value })
            .ToArray();

        var results = await NodeSetExporter.ReadAttributeBatchAsync((batch, _) =>
        {
            if (batch.Length > 1 || batch[0].NodeId == new NodeId(3u))
            {
                throw new ServiceResultException(StatusCodes.BadEncodingLimitsExceeded);
            }
            return Task.FromResult(new[] { new DataValue(new Variant(Convert.ToInt32(batch[0].NodeId.Identifier))) });
        }, nodes, CancellationToken.None);

        Assert.Equal(5, results.Length);
        Assert.Equal(1, results[0].WrappedValue.Value);
        Assert.Equal(2, results[1].WrappedValue.Value);
        Assert.Equal(StatusCodes.BadEncodingLimitsExceeded, results[2].StatusCode.Code);
        Assert.Equal(4, results[3].WrappedValue.Value);
        Assert.Equal(5, results[4].WrappedValue.Value);
    }

    [Fact]
    public async Task ShortResponse_PreservesPositionsAcrossSplitBatches()
    {
        var nodes = Enumerable.Range(1, 4)
            .Select(i => new ReadValueId { NodeId = new NodeId((uint)i) })
            .ToArray();

        var results = await NodeSetExporter.ReadAttributeBatchAsync((batch, _) =>
        {
            if (batch.Length > 2)
            {
                throw new ServiceResultException(StatusCodes.BadEncodingError);
            }
            return Task.FromResult(new[] { new DataValue(new Variant(Convert.ToInt32(batch[0].NodeId.Identifier))) });
        }, nodes, CancellationToken.None);

        Assert.Equal(4, results.Length);
        Assert.Equal(1, results[0].WrappedValue.Value);
        Assert.Equal(StatusCodes.BadCommunicationError, results[1].StatusCode.Code);
        Assert.Equal(3, results[2].WrappedValue.Value);
        Assert.Equal(StatusCodes.BadCommunicationError, results[3].StatusCode.Code);
    }
}
