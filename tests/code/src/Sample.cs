// Sample.cs -- C# fixture
namespace Fixture.Net
{
    public interface IPacketSink { void Accept(byte[] data); }

    public class PacketParser : IPacketSink
    {
        public const int MaxPacket = 1400;
        public void Accept(byte[] data)
        {
            if (data.Length > MaxPacket) throw new System.ArgumentException("too big");
        }
        private static int Checksum(byte[] data) { int s = 0; foreach (var b in data) s += b; return s; }
    }
}
