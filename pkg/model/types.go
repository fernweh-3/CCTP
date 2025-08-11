package model

// SourceMeta stores the basic metadata of the chaincode source.
type SourceMeta struct {
	ModuleName  string       // module name from go.mod
	PackageName string       // package name from the source file
	GoFiles     []string     // Absolute paths of all .go source files in the chaincode
	StubMethods []StubMethod // All methods provided by ChaincodeStubInterface
}

// StubMethod stores signature info for ChaincodeStubInterface methods
type StubMethod struct {
	Name    string   // Method name, e.g., "GetState"
	Args    []string // List of parameter types (in order)
	Returns []string // List of return types (in order)
}

// MethodInfo stores high-level AST analysis results
type MethodInfo struct {
	Name        string      // Method name, e.g., "CreateAsset"
	Receiver    string      // Type of the receiver (struct) that owns this method
	Params      []ParamInfo // List of parameters (name and type)
	ReturnTypes []string    // List of return types (in order)
}

// ParamInfo holds the name and type of a function parameter.
type ParamInfo struct {
	Name string // Parameter name
	Type string // Parameter type
}

// SSAPath represents a path through the SSA graph.
type SSAPath struct {
	Function    string         // Name of the function this path belongs to
	PathID      int            // Unique identifier for the path
	Calls       []SSACall      // List of calls made in this path
	Conditions  []SSACondition // List of conditions in this path
	ReturnValue SSAReturnValue // The return value of the function
}

// SSACall represents a call to a method in the SSA graph.
type SSACall struct {
	Method   string   // Method name
	Args     []string // List of argument types
	FromFunc string   // The intermediate function (e.g., AssetExists) that indirectly calls this method
}

// SSACondition represents a condition in the SSA graph.
type SSACondition struct {
	CondSSA   string          // Condition SSA representation
	FromInstr string          // The instruction that this condition is derived from
	DependsOn *DependencyInfo // Information about dependencies for this condition
}

// SSAReturnValue represents a return value in the SSA graph.
type SSAReturnValue struct {
	Type  string //  Type of return value, e.g., "error"
	Value string //  Value of return value, e.g., "call Errorf", "const(nil)", etc.
}

// DependencyInfo holds information about dependencies for SSA nodes.
type DependencyInfo struct {
	Function   string //  Function name, e.g., "AssetExists"
	StubMethod string //  Stub method name, e.g., "GetState"
	ValueVar   string //  Value variable name, e.g., "t5"
}

// FuzzTemplateData holds the data needed to generate fuzz tests.
type FuzzTemplateData struct {
	ModulePath             string
	StructName             string // Name of the struct that owns the methods
	PackageName            string
	FuncName               string
	ParamList              string
	SeedArgs               []string
	StubMockWithAssertions []StubMockWithAssertion // Each stub method's mock and assertion
}

// StubMockWithAssertion holds the mock and assertion information for a stub method.
type StubMockWithAssertion struct {
	Setup     string // Preparation work
	StubMock  string // Stub method mock
	CallLine  string // Call line
	Assertion string // Assertion
}

// DepKey defines a key used in grouping dependencies.
type DepKey struct {
	Function   string
	StubMethod string
}

// DepGroup holds a group of dependencies.
type DepGroup struct {
	Key       DepKey
	Conds     []SSACondition // All conditions in this group (preserved order)
	FirstSeen int            // Position of first appearance in path.Conditions, used for stable sorting
}
