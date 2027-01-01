/*
 * Copyright (c) 2015-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Urdr <https://github.com/Vanaheimr/Urdr>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using NUnit.Framework;

#endregion

namespace org.GraphDefined.Vanaheimr.Urdr.Tests
{

    [TestFixture]
    public sealed class TSAClientProgramTests
    {
        /// <summary>
        /// Without --url the client did nothing at all and reported success. Now it goes on to its
        /// default URL, and so fails here already at the certificate, before anything is sent.
        /// </summary>
        [Test]
        public async Task Main_WithoutURL_DoesNotSilentlySucceed()
        {
            var missing = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.pfx");

            Assert.That(await Client.Program.Main(["--cert", missing]), Is.EqualTo(1));
        }
    }

}
