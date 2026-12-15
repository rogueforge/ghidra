/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.plugin.core.analysis;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.*;
import ghidra.util.task.TaskMonitor;

/**
 * Finds the PDP-11 C runtime frame helpers {@code csv} and {@code cret} (PCC, 6th/7th Edition
 * UNIX and 2.x BSD) by their instruction patterns and makes them functions with those names,
 * so the csv/cret call fixups in the PDP11 compiler spec apply even to stripped binaries.
 * <p>
 * Every C function starts with {@code jsr r5,csv} and leaves through {@code jmp cret}; without
 * the fixups the decompiler cannot follow the R5 frame at all.
 */
public class Pdp11PccRuntimeAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "PDP-11 PCC Runtime (csv/cret)";
	private static final String DESCRIPTION =
		"Finds the PDP-11 C runtime helpers csv and cret by instruction pattern and creates " +
			"functions for them, so the compiler spec's csv/cret call fixups apply.";

	private static final String PROCESSOR = "PDP11";

	/** csv: mov r5,r0; mov sp,r5; mov r4,-(sp); mov r3,-(sp); mov r2,-(sp) (V6, V7, 2BSD) */
	static final int[] CSV = { 010500, 010605, 010446, 010346, 010246 };
	/** cret: mov r5,r2; mov -(r2),r4; mov -(r2),r3; mov -(r2),r2; mov r5,sp; mov (sp)+,r5; rts pc */
	static final int[] CRET = { 010502, 014204, 014203, 014202, 010506, 012605, 000207 };

	public Pdp11PccRuntimeAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(true);
		// Before disassembly follows calls into csv, and before function analysis
		setPriority(AnalysisPriority.FORMAT_ANALYSIS.before().before());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return PROCESSOR.equals(program.getLanguage().getProcessor().toString());
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Memory memory = program.getMemory();
		for (MemoryBlock block : memory.getBlocks()) {
			monitor.checkCancelled();
			if (!block.isInitialized() || !block.isExecute() || block.isOverlay()) {
				continue;
			}
			AddressSet range = set.intersectRange(block.getStart(), block.getEnd());
			if (range.isEmpty()) {
				continue;
			}
			mark(program, range, CSV, "csv", monitor, log);
			mark(program, range, CRET, "cret", monitor, log);
		}
		return true;
	}

	private void mark(Program program, AddressSetView range, int[] words, String name,
			TaskMonitor monitor, MessageLog log) throws CancelledException {
		byte[] pattern = toBytes(words);
		Memory memory = program.getMemory();
		for (AddressRange r : range) {
			Address start = r.getMinAddress();
			while (start != null && start.compareTo(r.getMaxAddress()) <= 0) {
				monitor.checkCancelled();
				Address found =
					memory.findBytes(start, r.getMaxAddress(), pattern, null, true, monitor);
				if (found == null) {
					break;
				}
				if ((found.getOffset() & 1) == 0) {
					makeFunction(program, found, name, monitor, log);
				}
				start = found.next();
			}
		}
	}

	private void makeFunction(Program program, Address entry, String name, TaskMonitor monitor,
			MessageLog log) {
		if (program.getListing().getInstructionAt(entry) == null) {
			new DisassembleCommand(entry, null, true).applyTo(program, monitor);
		}
		FunctionManager fm = program.getFunctionManager();
		Function f = fm.getFunctionAt(entry);
		try {
			if (f == null) {
				f = fm.createFunction(name, entry, new AddressSet(entry), SourceType.ANALYSIS);
			}
			else if (f.getSymbol().getSource() == SourceType.DEFAULT) {
				f.setName(name, SourceType.ANALYSIS);
			}
			// csv "returns" by jumping through r0 into its caller; never treat it as no-return
			f.setNoReturn(false);
		}
		catch (InvalidInputException | OverlappingFunctionException | DuplicateNameException e) {
			log.appendMsg(NAME, "Could not create " + name + " at " + entry + ": " +
				e.getMessage());
		}
	}

	private static byte[] toBytes(int[] words) {
		byte[] b = new byte[words.length * 2];
		for (int i = 0; i < words.length; i++) {
			b[2 * i] = (byte) words[i];
			b[2 * i + 1] = (byte) (words[i] >> 8);
		}
		return b;
	}
}
