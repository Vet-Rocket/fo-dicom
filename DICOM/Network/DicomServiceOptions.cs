// Copyright (c) 2012-2017 fo-dicom contributors.
// Licensed under the Microsoft Public License (MS-PL).

namespace Dicom.Network
{
    /// <summary>
    /// Options to control the behavior of the <see cref="DicomService"/> base class.
    /// </summary>
    public class DicomServiceOptions
    {
        #region INNER TYPES

        private static readonly object _locker = new object();

        private static DicomServiceOptions _Instance = new DicomServiceOptions();

        public static DicomServiceOptions Default
        {
            get
            {
                lock (_locker)
                {
                    //copy to prevent multi-thread access to member fields
                    return new DicomServiceOptions(_Instance);
                }
            }
        }

        public static void SetDefault(DicomServiceOptions newOpts)
        {
            if (newOpts != null)
            {
                lock (_locker)
                {
                    _Instance = new DicomServiceOptions(newOpts);
                }
            }
        }


        /// <summary>Default options for use with the <see cref="DicomService"/> base class.</summary>
        private static class DefaultValues
        {
            public static readonly bool LogDataPDUs = false;

            public static readonly bool LogDimseDatasets = false;

            public static readonly bool UseRemoteAEForLogName = false;

            public static readonly uint MaxCommandBuffer = 1 * 1024; //1KB

            public static readonly uint MaxDataBuffer = 1 * 1024 * 1024; //1MB

            public static readonly bool IgnoreSslPolicyErrors = false;

            public static readonly bool TcpNoDelay = true;

            public static readonly uint MaxDimseConcurrency = 1;// default to sequential processing

            public static readonly int PduWriteTimeoutMs = 5 * 60 * 1000; //5 minutes
        }

        #endregion

        #region CONSTRUCTORS

        /// <summary>Constructor</summary>
        public DicomServiceOptions()
        {
            LogDataPDUs = DefaultValues.LogDataPDUs;
            LogDimseDatasets = DefaultValues.LogDimseDatasets;
            UseRemoteAEForLogName = DefaultValues.UseRemoteAEForLogName;
            MaxCommandBuffer = DefaultValues.MaxCommandBuffer;
            MaxDataBuffer = DefaultValues.MaxDataBuffer;
            IgnoreSslPolicyErrors = DefaultValues.IgnoreSslPolicyErrors;
            TcpNoDelay = DefaultValues.TcpNoDelay;
            MaxDimseConcurrency = DefaultValues.MaxDimseConcurrency;
            PduWriteTimeoutMs = DefaultValues.PduWriteTimeoutMs;
        }

        public DicomServiceOptions(DicomServiceOptions src)
        {
            LogDataPDUs = src.LogDataPDUs;
            LogDimseDatasets = src.LogDimseDatasets;
            UseRemoteAEForLogName = src.UseRemoteAEForLogName;
            MaxCommandBuffer = src.MaxCommandBuffer;
            MaxDataBuffer = src.MaxDataBuffer;
            IgnoreSslPolicyErrors = src.IgnoreSslPolicyErrors;
            TcpNoDelay = src.TcpNoDelay;
            MaxDimseConcurrency = src.MaxDimseConcurrency;
            PduWriteTimeoutMs = src.PduWriteTimeoutMs;
        }
        #endregion

        #region PROPERTIES

        /// <summary>Write message to log for each P-Data-TF PDU sent or received.</summary>
        public bool LogDataPDUs { get; set; }

        /// <summary>Write command and data datasets to log.</summary>
        public bool LogDimseDatasets { get; set; }

        /// <summary>Use the AE Title of the remote host as the log name.</summary>
        public bool UseRemoteAEForLogName { get; set; }

        /// <summary>Maximum buffer length for command PDVs when generating P-Data-TF PDUs.</summary>
        public uint MaxCommandBuffer { get; set; }

        /// <summary>Maximum buffer length for data PDVs when generating P-Data-TF PDUs.</summary>
        public uint MaxDataBuffer { get; set; }

        /// <summary>DICOM client should ignore SSL certificate errors.</summary>
        public bool IgnoreSslPolicyErrors { get; set; }

        /// <summary>Enable or disable TCP Nagle algorithm.</summary>
        public bool TcpNoDelay { get; set; }

        /// <summary>Maximum number of received dimses to process in parallel</summary>
        public uint MaxDimseConcurrency { get; set; }

        /// <summary>
        /// The longest the write of one PDU to the socket may take, in milliseconds. A PDU is never longer than
        /// MaxDataBuffer, so a write that is still pending after this time means the receiver has stopped reading,
        /// and the connection is closed (DicomService.SendNextPDUAsync). It is a limit on one PDU, not on the
        /// message: a slow link that keeps moving is not cut. Zero or less: no limit.
        /// </summary>
        public int PduWriteTimeoutMs { get; set; }

        #endregion
    }
}
